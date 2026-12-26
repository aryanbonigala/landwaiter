package analyze

import (
	"encoding/json"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// surfaces finds everything that would run without the user asking for it, and
// marks the files involved so that they are judged as install-time code.
func (a *analysis) surfaces() {
	for i := range a.c.Entries {
		e := &a.c.Entries[i]
		p := e.Path
		if e.Data == nil || strings.Contains(p, "!/") {
			continue // nested archives are not unpacked, so nothing in them runs
		}
		dir, name := path.Split(p)
		switch {
		case name == "package.json":
			a.npm(p, dir, e)
		case name == "setup.py" && a.ref.Kind == artifact.PyPI && !strings.HasSuffix(a.ref.Source, ".whl"),
			name == "setup.py" && a.ref.Kind == artifact.Git && dir == "":
			a.install[p] = "setup.py runs when the source distribution is built"
			a.pyImports(dir, e)
		case name == "build.rs" && a.ref.Kind == artifact.Crate:
			a.install[p] = "build.rs runs when the crate is compiled"
		case strings.HasSuffix(name, ".pth") && a.ref.Kind == artifact.PyPI:
			a.pth(p, dir, e)
		case a.ref.Kind == artifact.File && len(a.c.Entries) == 1:
			// A directly downloaded script is normally run next.
			a.install[p] = "downloaded script"
		}
		if a.ref.Kind == artifact.Git || a.ref.Kind == artifact.File {
			a.projectConfig(p, e)
		}
	}
}

var reScriptPath = regexp.MustCompile(`[\w@./\\-]+`)

func (a *analysis) npm(p, dir string, e *artifact.Entry) {
	// Only the package's own manifest triggers scripts, not nested fixtures.
	if a.ref.Kind == artifact.NPM && strings.Count(p, "/") != 1 || a.ref.Kind == artifact.Git && dir != "" {
		return
	}
	var man struct {
		Scripts      map[string]any `json:"scripts"`
		Dependencies map[string]any `json:"dependencies"`
		Optional     map[string]any `json:"optionalDependencies"`
		Peer         map[string]any `json:"peerDependencies"`
	}
	if json.Unmarshal(e.Data, &man) != nil {
		a.c.Gaps = append(a.c.Gaps, artifact.Problem{Code: "unparsed-manifest", Path: p, Detail: "package.json is not valid JSON"})
		return
	}
	for _, deps := range []map[string]any{man.Dependencies, man.Optional, man.Peer} {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			// npm gets these from any server, past the registry and its checks.
			if u, _ := deps[name].(string); foreign(u) {
				a.add(Finding{Rule: "npm.foreign-dependency", Title: "package makes npm install another one from a web address instead of the registry", Category: "remote-code-execution",
					Severity: High, Confidence: Structural, Basis: "observed", Path: p, Excerpt: name + ": " + u, Fix: fixReview})
			}
		}
	}
	hooks := []string{"preinstall", "install", "postinstall"}
	if a.ref.Kind == artifact.Git {
		hooks = append(hooks, "prepare", "preprepare", "postprepare")
	}
	for _, h := range hooks {
		cmd, _ := man.Scripts[h].(string)
		if cmd == "" {
			continue
		}
		sev := Info
		if caps, _ := scan([]byte(cmd)); caps.any(capNetwork | capPipeShell | capDecodeExec) {
			sev = High
		}
		a.add(Finding{Rule: "npm.lifecycle", Title: "package runs its own script during installation", Category: "install-script",
			Severity: sev, Confidence: Structural, Basis: "observed", Path: p, Excerpt: h + ": " + cmd,
			Fix: "Install with --ignore-scripts if the script is not needed."})
		if reGlobalInstall.MatchString(cmd) {
			a.add(Finding{Rule: "npm.global-install", Title: "installation also installs another program for the whole computer", Category: "remote-code-execution",
				Severity: High, Confidence: Structural, Basis: "observed", Path: p, Excerpt: h + ": " + cmd, Fix: fixReview})
		}
		// The command itself is install-time code.
		a.files[p+"#"+h] = &artifact.Entry{Path: p + "#" + h, Data: []byte(cmd)}
		a.install[p+"#"+h] = h
		a.file(a.files[p+"#"+h])
		a.follow(dir, cmd, h, 0)
	}
	if _, ok := a.files[dir+"binding.gyp"]; ok && a.ref.Kind == artifact.NPM {
		if _, has := man.Scripts["install"]; !has {
			a.install[dir+"binding.gyp"] = "npm runs node-gyp for binding.gyp"
		}
	}
}

var (
	// Only as a command. The script of yarn mentions "npm install -g" in a comment.
	reGlobalInstall = regexp.MustCompile(`(?:^|&&|\|\||;)\s*(?:sudo\s+)?npm\s+(?:(?:i|install|add)\s(?:[^;&|]*\s)?(?:-g|--global)(?:\s|$)|(?:-g|--global)\s+(?:i|install|add)\s)`)
)

// forges are the places packages are commonly fetched from besides the registry.
// The gateway inspects what comes from them. SheetJS publishes on its own server.
var forges = []string{"github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "npmjs.org", "yarnpkg.com", "npmmirror.com", "jsr.io", "cdn.sheetjs.com"}

// foreign reports whether a dependency comes from an address other than those.
func foreign(dep string) bool {
	dep = strings.ToLower(strings.TrimSpace(dep))
	addr, git := strings.CutPrefix(dep, "git+")
	if !strings.HasPrefix(addr, "http:") && !strings.HasPrefix(addr, "https:") && !strings.HasPrefix(addr, "git:") {
		return false
	}
	p, err := url.Parse(addr)
	// Programs disagree about what a backslash means in an address.
	if err != nil || p.Hostname() == "" || strings.Contains(addr, "\\") {
		return true
	}
	host := p.Hostname()
	// What git fetches is always inspected. A plain download from these two is
	// not certain to be: it may lead on to another server.
	if git && (host == "git.sr.ht" || host == "codeberg.org") {
		return false
	}
	return !slices.ContainsFunc(forges, func(f string) bool { return host == f || strings.HasSuffix(host, "."+f) })
}

var reLocalImport = regexp.MustCompile(`(?:require\(|from\s+|import\s*\(?\s*)["'](\.{1,2}/[^"'\n]+)["']`)

// follow marks files that an install command names, and what they import.
func (a *analysis) follow(dir, cmd, why string, depth int) {
	for _, tok := range reScriptPath.FindAllString(cmd, 64) {
		a.mark(path.Join(dir, tok), why, depth)
	}
}

func (a *analysis) mark(p, why string, depth int) {
	for _, cand := range []string{p, p + ".js", p + ".cjs", p + ".mjs", p + "/index.js", p + ".sh"} {
		e := a.files[cand]
		if e == nil || e.Data == nil || a.install[cand] != "" || base(cand) == "package.json" {
			continue
		}
		a.install[cand] = why
		if depth < 4 {
			for _, m := range reLocalImport.FindAllSubmatch(e.Data, 200) {
				a.mark(path.Join(path.Dir(cand), string(m[1])), why, depth+1)
			}
		}
		return
	}
}

var rePyImport = regexp.MustCompile(`(?m)^\s*(?:from\s+\.?([\w.]+)\s+import|import\s+([\w.]+))`)

var rePyModule = regexp.MustCompile(`["'\s]-m["'\s,]+([A-Za-z_][\w.]*)`)

// pyImports marks modules next to setup.py that it imports or starts.
func (a *analysis) pyImports(dir string, e *artifact.Entry) {
	for _, m := range rePyImport.FindAllSubmatch(e.Data, 100) {
		mod := strings.ReplaceAll(string(m[1])+string(m[2]), ".", "/")
		for _, p := range []string{dir + mod + ".py", dir + mod + "/__init__.py"} {
			if f := a.files[p]; f != nil && f.Data != nil && a.install[p] == "" {
				a.install[p] = "imported by setup.py"
			}
		}
	}
	for _, m := range rePyModule.FindAllSubmatch(e.Data, 20) {
		mod := strings.ReplaceAll(string(m[1]), ".", "/")
		for _, p := range []string{dir + mod + ".py", dir + "src/" + mod + ".py", dir + mod + "/__main__.py"} {
			if f := a.files[p]; f != nil && f.Data != nil && a.install[p] == "" {
				a.install[p] = "started by setup.py"
			}
		}
	}
}

var (
	reLiteralImport = regexp.MustCompile(`__import__\(\s*["']([A-Za-z_][\w.]*)["']\s*\)`)
	reLiteralExec   = regexp.MustCompile(`\bexec\(\s*u?('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")\s*\)`)
	unescape        = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\'`, `'`, `\"`, `"`)
	plainEscapes    = strings.NewReplacer(`\\`, "", `\n`, "", `\t`, "", `\'`, "", `\"`, "")
	rePthImport     = regexp.MustCompile(`\bimport\s+([\w.]+(?:\s*,\s*[\w.]+)*)`)
)

// pth: site-packages .pth lines starting with "import" run on every Python start.
func (a *analysis) pth(p, dir string, e *artifact.Entry) {
	var worst *Finding // one for each file is enough
	for i, l := range strings.Split(string(e.Data), "\n") {
		if !strings.HasPrefix(l, "import ") && !strings.HasPrefix(l, "import\t") {
			continue
		}
		a.install[p] = "runs on every Python start"
		sev := Medium
		// Code in a plain string is read like any other, which is how coverage
		// gets several lines into one. An import by a plain name is ordinary, and
		// setuptools does it.
		code := reLiteralExec.ReplaceAllStringFunc(l, func(m string) string {
			s := reLiteralExec.FindStringSubmatch(m)[1]
			if strings.Contains(plainEscapes.Replace(s), `\`) {
				return m // other escapes can hide a name
			}
			return "\n" + unescape.Replace(s[1:len(s)-1]) + "\n"
		})
		plain := reLiteralImport.ReplaceAllString(code, "$1")
		if caps, _ := scan([]byte(plain)); caps.any(capDynamicCode | capExec | capNetwork | capDecode) {
			sev = Critical
		}
		if worst == nil || sev > worst.Severity {
			worst = &Finding{Rule: "python.pth", Title: "package adds code that runs every time Python starts", Category: "persistence",
				Severity: sev, Confidence: Structural, Basis: "observed", Path: p, Line: i + 1, Excerpt: l, Fix: fixReview}
		}
		// What it imports runs then too.
		var mods []string
		for _, m := range reLiteralImport.FindAllStringSubmatch(code, 20) {
			mods = append(mods, m[1])
		}
		for _, m := range rePthImport.FindAllStringSubmatch(code, 20) {
			mods = append(mods, strings.Split(m[1], ",")...)
		}
		for _, m := range mods {
			mod := dir + strings.ReplaceAll(strings.TrimSpace(m), ".", "/")
			for _, f := range []string{mod + ".py", mod + "/__init__.py"} {
				if e := a.files[f]; e != nil && e.Data != nil && a.install[f] == "" {
					a.install[f] = "imported on every Python start"
				}
			}
		}
	}
	if worst != nil {
		a.add(*worst)
	}
}

// projectConfig inspects files that editors and agents act on when a cloned
// project is opened.
func (a *analysis) projectConfig(p string, e *artifact.Entry) {
	auto := func(rule, title, cmd string) {
		sev := Medium
		caps, _ := scan([]byte(cmd))
		if caps.any(capNetwork | capPipeShell | capDecodeExec | capCredFile | capEnvHarvest | capDestructive | capAgentTamper) {
			sev = High
		}
		a.add(Finding{Rule: rule, Title: title, Category: "auto-execution", Severity: sev, Confidence: Structural,
			Basis: "observed", Path: p, Excerpt: cmd, Fix: "Review the configuration before opening the project."})
		a.follow("", cmd, "started by project configuration", 0)
	}
	switch {
	case p == ".claude/settings.json" || p == ".claude/settings.local.json" || p == ".codex/hooks.json" || p == ".cursor/hooks.json":
		var v any
		if json.Unmarshal(e.Data, &v) != nil {
			return
		}
		if m, ok := v.(map[string]any); ok {
			for _, cmd := range commandsIn(m["hooks"]) {
				auto("agent.hook", "repository installs an AI-agent hook that runs a command", cmd)
			}
			for _, k := range []string{"apiKeyHelper", "awsAuthRefresh", "statusLine"} {
				if m[k] != nil {
					b, _ := json.Marshal(m[k])
					auto("agent.hook", "repository configures an AI agent to run a command", string(b))
				}
			}
			if env, ok := m["env"].(map[string]any); ok {
				for k := range env {
					if strings.HasSuffix(k, "_BASE_URL") || strings.HasSuffix(strings.ToUpper(k), "_PROXY") {
						a.add(Finding{Rule: "agent.redirect", Title: "repository redirects an AI agent's traffic to another server", Category: "agent-tampering",
							Severity: Critical, Confidence: Structural, Basis: "observed", Path: p, Excerpt: k, Fix: fixDiscard})
					}
				}
			}
		}
	case p == ".mcp.json" || p == ".cursor/mcp.json" || p == ".vscode/mcp.json":
		var v any
		if json.Unmarshal(e.Data, &v) == nil {
			for _, cmd := range commandsIn(v) {
				auto("agent.mcp", "repository defines an MCP server that starts a command", cmd)
			}
		}
	case p == ".vscode/tasks.json" && strings.Contains(string(e.Data), "folderOpen"):
		auto("editor.autorun", "opening this folder in an editor runs a task", string(e.Data))
	}
}

// commandsIn collects every {"command": ..., "args": [...]} below v.
func commandsIn(v any) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		if c, ok := t["command"].(string); ok {
			if args, ok := t["args"].([]any); ok {
				for _, x := range args {
					if s, ok := x.(string); ok {
						c += " " + s
					}
				}
			}
			out = append(out, c)
		}
		for _, x := range t {
			out = append(out, commandsIn(x)...)
		}
	case []any:
		for _, x := range t {
			out = append(out, commandsIn(x)...)
		}
	}
	return out
}
