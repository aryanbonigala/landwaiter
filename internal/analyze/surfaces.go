package analyze

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// surfaces finds everything that would run without the user asking for it, and
// marks the files involved so that they are judged as install-time code.
// Python needs one of these to do anything. The target of a link rarely has them.
var reCodeInLink = regexp.MustCompile(`[\s(]`)

func (a *analysis) surfaces() {
	seen := map[string]bool{}
	files := 0
	for i := range a.c.Entries {
		if !a.c.Entries[i].Aside && len(a.c.Entries[i].Path) <= maxPath {
			files++
		}
	}
	for i := range a.c.Entries {
		e := &a.c.Entries[i]
		if len(e.Path) > maxPath {
			continue
		}
		p := e.Path
		if e.Target != "" && a.files[p] != nil {
			e = a.files[p]
		}
		linked := e.Path != p
		if own := &a.c.Entries[i]; linked && a.ref.Kind == artifact.PyPI && (strings.HasSuffix(p, ".py") || strings.HasSuffix(p, ".pth")) && reCodeInLink.Match(own.Data) && !own.Nested {
			a.add(Finding{Rule: "archive.ambiguous-archive", Title: "a link has code as its target, which pip writes to a file", Category: "archive-safety",
				Severity: Critical, Confidence: Structural, Basis: "observed", Path: p})
		}
		if linked && seen[p] {
			continue
		}
		seen[p] = linked
		if a.ref.Kind == artifact.File && !linked && e.Binary && !e.Nested && e.ShellRuns() {
			e.OnlyText() // the next command may run it
		}
		// In a source distribution, a .pth file that is not text is a model.
		model := strings.HasSuffix(p, ".pth") && e.NotText && !strings.HasSuffix(a.ref.Source, ".whl")
		if why := a.runsAnyway(p); why != "" && !e.Nested && !model {
			a.unread(e, why)
		}
		if e.Data == nil || e.Nested || e.Binary {
			continue // nested archives are not unpacked, so nothing in them runs
		}
		name := path.Base(p)
		if linked && (name == "package.json" || name == "setup.py" || strings.HasSuffix(name, ".pth")) && !a.again(e) {
			return
		}
		if e.Raw {
			a.runs(e.Path, "downloaded script") // whatever else it is
		}
		a.surface(p, e, files == 1 && !e.Aside || files == 0)
	}
	for _, read := range a.last {
		read()
	}
	// "npm run build" often names the source of the whole program for a compiler. After
	// everything else, so that it changes nothing about what runs more directly.
	a.from = maxImports + 1
	for _, read := range a.startedLast {
		read()
	}
	a.from = 0
}

// Python only reads .pth files next to the packages. Elsewhere the ending is
// common for the weights of a model.
var (
	reSitePth  = regexp.MustCompile(`^(?:[^/]+/)?(?:src/|[^/]+\.data/(?:purelib|platlib)/)?[^/]+\.pth$`)
	reWheelPth = regexp.MustCompile(`^(?:[^/]+\.data/(?:purelib|platlib)/)?[^/]+\.pth$`) // it has no folder around everything
)

// runsAnyway returns why the package manager runs or obeys the file, if it does.
func (a *analysis) runsAnyway(p string) string {
	name := path.Base(p)
	top := strings.Count(p, "/") == 1
	switch {
	case a.ref.Kind == artifact.NPM && top && name == "package.json":
		return "npm runs the scripts it names"
	case a.ref.Kind == artifact.PyPI && top && name == "setup.py" && !strings.HasSuffix(a.ref.Source, ".whl"):
		return "setup.py runs when the source distribution is built"
	case a.ref.Kind == artifact.PyPI && (reWheelPth.MatchString(p) || !strings.HasSuffix(a.ref.Source, ".whl") && reSitePth.MatchString(p)):
		return "runs on every Python start"
	case a.ref.Kind == artifact.Crate && top && name == "build.rs":
		return "build.rs runs when the crate is compiled"
	}
	return ""
}

var reChangeDir = regexp.MustCompile(`\b(?:cd|pushd)\s+["']?([\w@./-]+)`)

var reScriptPath = regexp.MustCompile(`[\w@./\\-]+`)

// readJSON is json.Unmarshal, but accepts numbers of any size, as JavaScript does.
func readJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("something follows the value")
	}
	return nil
}

func field(m map[string]any, name string) map[string]any {
	f, _ := m[name].(map[string]any)
	return f
}

func (a *analysis) npm(p, dir string, e *artifact.Entry) {
	// Only the package's own manifest triggers scripts, not nested fixtures.
	if a.ref.Kind == artifact.NPM && strings.Count(p, "/") != 1 || a.ref.Kind == artifact.Git && dir != "" {
		return
	}
	var scripts map[string]any
	var needs []map[string]any
	var man map[string]any
	if a.simple {
		// Some programs take the first of two entries, or do not look at the case.
		var m struct {
			Scripts      map[string]any `json:"scripts"`
			Dependencies map[string]any `json:"dependencies"`
			Optional     map[string]any `json:"optionalDependencies"`
			Peer         map[string]any `json:"peerDependencies"`
		}
		if json.Unmarshal(e.Data, &m) != nil {
			return
		}
		scripts, needs = m.Scripts, []map[string]any{m.Dependencies, m.Optional, m.Peer}
	} else {
		// npm takes only these exact names, ignores fields it cannot use, and accepts a
		// byte order mark. Go would also take "Scripts" for "scripts".
		if readJSON(bytes.TrimPrefix(e.Text(), []byte("\ufeff")), &man) != nil {
			a.c.Gaps = append(a.c.Gaps, artifact.Problem{Code: "unparsed-manifest", Path: p, Detail: "package.json is not valid JSON"})
			if a.ref.Kind == artifact.NPM {
				a.add(Finding{Rule: "npm.unread-manifest", Title: "package.json cannot be read, so the scripts it may run are unknown", Category: "install-script",
					Severity: High, Confidence: Structural, Basis: "observed", Path: p, Fix: fixReview})
			}
			return
		}
		scripts, needs = field(man, "scripts"), []map[string]any{field(man, "dependencies"), field(man, "optionalDependencies"), field(man, "peerDependencies")}
	}
	for _, deps := range needs {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			// npm gets these from any server, past the registry and its checks.
			if u, _ := deps[name].(string); a.foreign(u) {
				a.add(Finding{Rule: "npm.foreign-dependency", Title: "package makes npm install another one from a web address instead of the registry", Category: "remote-code-execution",
					Severity: High, Confidence: Structural, Basis: "observed", Path: p, Excerpt: name + ": " + u, Fix: fixReview})
			}
		}
	}
	// These are run as JavaScript later, whatever they look like.
	programs := append(slices.Collect(maps.Values(field(man, "bin"))), man["main"], man["bin"])
	for _, s := range programs {
		if name, _ := s.(string); name != "" {
			if !a.afford(len(dir) + len(name)) {
				return
			}
			if f := a.files[path.Join(dir, name)]; f != nil && f.Data != nil && artifact.Sniff(f.Data) != artifact.FmtNative {
				if !f.Plain && !f.Nested {
					a.used[f.Path] = true // also in a folder for documents
				}
				f.AsText()
			}
		}
	}
	hooks := []string{"preinstall", "install", "postinstall"}
	if a.ref.Kind == artifact.Git {
		hooks = append(hooks, "prepare", "preprepare", "postprepare")
	}
	byItself := len(hooks) // the others are started by these
	seen := map[string]bool{}
	for _, h := range hooks {
		seen[h] = true
	}
	for i := 0; i < len(hooks); i++ { // grows by the scripts that these start
		h := hooks[i]
		cmd, _ := scripts[h].(string)
		if cmd == "" {
			continue
		}
		if !a.simple {
			if i >= byItself {
				a.work += maxWork / 1000 // each is reported, and no package needs that many
			}
			if !a.afford(min(maxPath, len(h)+len(cmd)/64)) {
				return
			}
			for _, name := range starts(cmd, scripts) {
				if !seen[name] {
					seen[name] = true
					hooks = append(hooks, name)
				}
			}
		}
		sev := Info
		plain := cmd
		if i >= byItself && !reAxios.MatchString(cmd) { // a name such as build:axios is no download
			plain = strings.ReplaceAll(cmd, "axios", "")
		}
		if caps, _ := scan([]byte(plain)); caps.any(capNetwork | capPipeShell | capDecodeExec) {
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
		e := &artifact.Entry{Path: p + "#" + h, Data: []byte(cmd)} // not in files, where one can have this name
		a.install[e.Path] = h
		a.file(e)
		if i < byItself {
			a.follow(dir, cmd, h)
		} else {
			a.startedLast = append(a.startedLast, func() { a.follow(dir, cmd, h) })
		}
	}
	if _, ok := a.files[dir+"binding.gyp"]; ok && a.ref.Kind == artifact.NPM {
		if _, has := scripts["install"]; !has {
			a.runs(dir+"binding.gyp", "npm runs node-gyp for binding.gyp")
			if !a.simple {
				a.unread(a.files[dir+"binding.gyp"], "npm runs node-gyp for binding.gyp")
			}
		}
	}
}

// starts returns the scripts of a package that a command may start, as in "npm run
// build", with those that npm runs before and after. A command can be written in many
// ways, so every word in it that is the name of a script counts.
func starts(cmd string, scripts map[string]any) (names []string) {
	if !reStarts.MatchString(cmd) {
		return nil
	}
	seen := map[string]bool{}
	add := func(name string) {
		if _, ok := scripts[name].(string); ok && !seen[name] {
			seen[name] = true
			names = append(names, "pre"+name, name, "post"+name)
		}
	}
	for _, w := range strings.FieldsFunc(cmd, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'<>\\;&|()`=,{}", r) }) {
		add(w)
		switch w {
		case "t", "tst", "it", "install-test", "cit", "clean-install-test":
			add("test")
		case "restart":
			add("stop")
			add("start")
		}
	}
	return names
}

var reStarts = regexp.MustCompile(`\b(?:npm|pnpm|yarn|yarnpkg|bun|run-[sp])\b|npm_execpath|--run\b`)

var (
	// Only as a command. The script of yarn mentions "npm install -g" in a comment.
	reGlobalInstall = regexp.MustCompile(`(?:^|&&|\|\||;)\s*(?:sudo\s+)?npm\s+(?:(?:i|install|add)\s(?:[^;&|]*\s)?(?:-g|--global)(?:\s|$)|(?:-g|--global)\s+(?:i|install|add)\s)`)
)

// foreign reports whether a dependency comes from an address other than the places
// that packages are commonly fetched from. The gateway inspects what comes from
// those, and from the hosts that the user listed.
func (a *analysis) foreign(dep string) bool {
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
	return !artifact.MatchHost(host, a.inspected) && !slices.ContainsFunc(artifact.Hosts, func(h artifact.Host) bool {
		return h.Site != "" && (host == h.Site || strings.HasSuffix(host, "."+h.Site))
	})
}

var reLocalImport = regexp.MustCompile(`(?:require\(|from\s+|import\s*\(?\s*)["'](\.{1,2}/[^"'\n]+)["']`)

// reImport also finds a folder, as in require('..').
var reImport = regexp.MustCompile(`(?:require\(|from\s+|import\s*\(?\s*)["'](\.{1,2}(?:/[^"'\n]*)?)["']`)

// inFolder returns the files that Node.js looks for if a name is no file, in its
// order: what the main field of the package.json there names, and index.js.
func (a *analysis) inFolder(p string, byMain bool) (names []string, ok bool) {
	if !byMain && (p == "" || p == ".") {
		return nil, true // "git add ." says nothing about index.js
	}
	if e := a.files[path.Join(p, "package.json")]; e != nil && !a.simple && byMain {
		if a.from == 0 {
			a.unread(e, "says which file of its folder runs")
		}
		list, known := a.mains[e.Path]
		if !known {
			for _, e := range append(a.others[e.Path], e) {
				if !a.again(e) {
					return nil, false
				}
				var m map[string]any
				err := readJSON(bytes.TrimPrefix(e.Text(), []byte("\ufeff")), &m)
				if main, ok := m["main"].(string); err == nil && ok {
					list = append(list, main)
				} else {
					// Node.js may read a file differently that has it twice, or something at the end.
					for _, m := range reMain.FindAllSubmatch(e.Data, -1) {
						var main string
						if json.Unmarshal(m[1], &main) == nil && !slices.Contains(list[max(0, len(list)-8):], main) {
							list = append(list, main)
						}
					}
				}
			}
			a.mains[e.Path] = list
		}
		for _, main := range list {
			if main == "" || len(main) > maxPath {
				continue // no name of a file
			}
			if !a.afford(len(p) + 1 + len(main)) {
				return nil, false
			}
			m := path.Join(p, main)
			names = append(names, m, m+".js", m+"/index.js")
		}
	}
	return append(names, path.Join(p, "index.js")), true
}

var reMain = regexp.MustCompile(`"main"\s*:\s*("(?:[^"\\\n]|\\.)*")`)

// Following what installation runs has a budget, counted in bytes of the names
// involved. Real packages need far less. Beyond it the analysis is incomplete, so
// that nobody can hide a file behind many others or keep the analysis busy.
const (
	maxWork = 64 << 20
	maxPath = 4096 // as in the kernel
)

// afford takes the work for one name of this length from the budget.
func (a *analysis) afford(length int) bool {
	a.work += 200 + length
	if a.work > maxWork || length > maxPath {
		a.res.Incomplete = true
	}
	return !a.res.Incomplete
}

// follow marks files that an install command names, and what they import.
func (a *analysis) follow(dir, cmd, why string) {
	if a.simple {
		a.followPlain(dir, cmd, why)
		return
	}
	dirs, at := []string{dir}, dir
	for _, m := range reChangeDir.FindAllStringSubmatch(cmd, -1) {
		if !a.afford(len(at)+1+len(m[1])) || !a.afford(len(dir)+1+len(m[1])) {
			return
		}
		at = path.Join(at, m[1])
		dirs = append(dirs, path.Join(dir, m[1]), at)
	}
	dirs = unique(dirs)
	a.followNames(dirs, cmd, why)
}

var reAxios = regexp.MustCompile(`axios\s*(?:\(|\.\w+\s*\()|["']axios\\?["']`)

// reNode finds the programs that run the main file of a folder, as "node ." does.
var reNode = regexp.MustCompile(`(?i)\b(?:node|nodejs|bun|deno|electron|tsx|ts-node|nodemon)(?:\.exe)?(?:["'\s]|$)|node_execpath`)

var (
	// rePart is one of the commands in a line. What is in quotes belongs together.
	rePart = regexp.MustCompile(`(?:"[^"]*"|'[^']*'|[^;&|\n])+`)
	// reInstall is one that only installs, also if it is bun that does it.
	reInstall = regexp.MustCompile(`^\s*(?:\w+=[\w.-]*\s+)*(?:npm|pnpm|yarn|bun)(?:\s+--(?:prefix|cwd|dir)[\s=]+\S+)?\s+(?:install|i|ci|add)(?:\s|$)`)
	// reBunRun starts a script by its name. The folder it says is not what runs.
	reBunRun = regexp.MustCompile(`^\s*(?:\w+=[\w.-]*\s+)*bun\s(?:.*\s)?run\s+[\w:-]+(?:\s|$)`)
	reBunIn  = regexp.MustCompile(`\s--(?:cwd|filter)[\s=]+\S+`)
)

// mainOf returns the words of a command that Node.js or a similar program gets, which
// runs the main file of a folder. In "cd server && node ../setup.js", server is none.
func mainOf(cmd string) map[string]bool {
	words := map[string]bool{}
	for _, part := range rePart.FindAllString(strings.ReplaceAll(cmd, "\\\n", " "), -1) {
		if reInstall.MatchString(part) || !reNode.MatchString(part) {
			continue
		}
		if reBunRun.MatchString(part) {
			part = reBunIn.ReplaceAllString(part, " ")
		}
		for _, tok := range reScriptPath.FindAllString(part, -1) {
			words[tok] = true
		}
	}
	return words
}

// imports returns what JavaScript in a command imports, as in node -e "require('./x')".
func imports(cmd string) (names []string) {
	cmd = strings.ReplaceAll(cmd, "\\", "")
	for _, m := range reImport.FindAllStringSubmatchIndex(cmd, -1) {
		names = append(names, cmd[m[2]:m[3]])
	}
	return unique(names)
}

func (a *analysis) followNames(dirs []string, cmd, why string) {
	toks := unique(reScriptPath.FindAllString(cmd, -1))
	node, byMain := reNode.MatchString(cmd), mainOf(cmd)
	if a.unlike == nil {
		a.unlike = map[string][]*artifact.Entry{}
		for i := range a.c.Entries {
			name := a.c.Entries[i].Path
			if e := a.files[name]; e != nil && e.Binary && !e.Nested && e.Data != nil {
				a.unlike[path.Base(name)] = append(a.unlike[path.Base(name)], e)
			}
		}
	}
	// In the order of the command, because a file that is reached by a shorter way
	// first is judged more strictly.
	for _, d := range dirs {
		for _, tok := range toks {
			if len(tok) > maxPath {
				continue // data in the command, no name of a file
			}
			a.node = byMain[tok]
			if !a.afford(len(d)+1+len(tok)) || !a.mark(path.Join(d, tok), why) {
				return
			}
		}
	}
	a.node = node
	for _, name := range imports(cmd) {
		if len(name) > maxPath {
			continue
		}
		for _, d := range dirs {
			if !a.afford(len(d)+1+len(name)) || !a.mark(path.Join(d, name), why) {
				return
			}
		}
	}
	// A file that does not look like a script but has the name of one that is run is
	// worth a look, wherever it is.
	for _, tok := range toks {
		name := path.Base(tok)
		for _, e := range a.unlike[name] {
			if !a.mark(e.Path, why) {
				return
			}
		}
		delete(a.unlike, name)
	}
}

// unique removes repeated strings and keeps the order.
func unique(l []string) (out []string) {
	seen := map[string]bool{}
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// maxImports is how many imports away from the install command a file still belongs
// to the installation. Some install scripts load the whole program, as that of nx
// does. Beyond that only the worst counts as code that an installation runs,
// because an author can put any number of files in between.
const maxImports = 4

// mark notes that p runs, and what it imports. It returns false if that is too
// much work.
func (a *analysis) mark(p, why string) bool {
	ok := a.visit(p, why, a.from, a.node)
	for ok && len(a.later) > 0 {
		p, a.later = a.later[len(a.later)-1], a.later[:len(a.later)-1]
		ok = a.visit(p, why, maxImports+1, true)
	}
	return ok
}

func (a *analysis) visit(p, why string, imports int, byMain bool) bool {
	if !a.afford(len(p)) {
		return false
	}
	deep := imports > maxImports
	// Tools do not agree on which of these files runs, and some leave out files that
	// others unpack. So nothing ends the search: every file that could run counts.
	names, ok := a.inFolder(p, byMain)
	if !ok {
		return false
	}
	for _, cand := range append([]string{p, p + ".js", p + ".cjs", p + ".mjs", p + ".sh"}, names...) {
		e := a.files[cand]
		if e == nil {
			continue
		}
		if imports == 0 {
			a.unread(e, why) // also if a program imported it before
		}
		if d, known := a.dist[e.Path]; known && (deep || d <= maxImports) {
			continue
		}
		// Commands and programs often read a manifest. It is only run if it is none.
		if base(cand) == "package.json" && !e.Partial && json.Valid(e.Data) {
			a.dist[e.Path] = 0
			continue
		}
		if a.from > 0 && a.install[e.Path] == "" {
			a.started[e.Path] = true
			if e.Binary && !slices.ContainsFunc(a.others[e.Path], func(o *artifact.Entry) bool { return !o.Binary }) {
				a.notText[e.Path] = true
			}
		}
		known := a.install[e.Path] != "" && !a.deep[e.Path]
		a.dist[e.Path] = imports
		if path.Ext(e.Path) != ".json" && a.from == 0 { // a program imports it as data, a compiler reads it
			a.unread(e, why)
		}
		if e.Data == nil {
			a.install[e.Path] = why // reported once
			continue
		}
		e.AsText() // whatever it looks like, it may be run as a script
		a.install[e.Path], a.deep[e.Path] = why, deep && !known
		dir := path.Dir(e.Path) // Node.js goes by the real place of a file
		texts := e.Texts()
		for _, e := range a.others[e.Path] {
			e.AsText()
			texts = append(texts, e.Texts()...)
		}
		for _, t := range texts {
			// One at a time: a list for each of the files on the way would take much memory.
			for m := reImport.FindSubmatchIndex(t); m != nil; m = reImport.FindSubmatchIndex(t) {
				name := string(t[m[2]:m[3]])
				t = t[m[1]:]
				if !a.afford(len(dir) + 1 + len(name)) {
					return false
				}
				next := path.Join(dir, name)
				if imports >= maxImports {
					a.later = append(a.later, next)
				} else if !a.visit(next, why, imports+1, true) {
					return false
				}
			}
		}
	}
	return true
}

// again takes the work for reading a file once more from the budget. A few
// bytes make a link to a large file, so there can be many.
func (a *analysis) again(e *artifact.Entry) bool {
	if a.work += len(e.Data); a.work > maxWork {
		a.res.Incomplete = true
	}
	return !a.res.Incomplete
}

// unread reports a file that runs during installation but was not read to its end.
func (a *analysis) unread(e *artifact.Entry, why string) {
	if !a.lenient && !a.partial[e.Path] && (e.Data == nil && e.Link == "" || e.Partial) {
		a.partial[e.Path] = true
		a.add(Finding{Rule: "install.unread-program", Title: "installation runs or names a large file that was not inspected in full", Category: "install-script",
			Severity: High, Confidence: Structural, Basis: "observed", Path: e.Path, Excerpt: why, Fix: fixReview})
	}
}

var rePyImport = regexp.MustCompile(`(?m)^\s*(?:from\s+\.?([\w.]+)\s+import|import\s+([\w.]+))`)

var rePyModule = regexp.MustCompile(`["'\s]-m["'\s,]+([A-Za-z_][\w.]*)`)

// runs notes that the installation runs a file directly, even if something else
// reaches it only after many imports.
func (a *analysis) runs(p, why string) {
	a.install[p] = why
	delete(a.deep, p)
}

// imported marks a file, if there is one, as a part of the installation.
func (a *analysis) imported(p, why string) {
	f := a.files[p]
	if a.simple {
		if f != nil && f.Data != nil && a.install[p] == "" {
			a.install[p] = why
		}
		return
	}
	if a.afford(len(p)) && f != nil {
		a.unread(f, why)
		f.AsText() // as in visit
		a.runs(f.Path, why)
	}
}

// pyImports marks modules next to setup.py that it imports or starts.
func (a *analysis) pyImports(dir string, e *artifact.Entry) {
	text, most, mostModules := bytes.Join(e.Texts(), []byte("\n")), -1, -1
	if a.simple {
		text, most, mostModules = e.Data, 100, 20
	}
	seen := map[string]bool{}
	for _, m := range rePyImport.FindAllSubmatch(text, most) {
		mod := strings.ReplaceAll(string(m[1])+string(m[2]), ".", "/")
		if seen[mod] {
			continue
		}
		seen[mod] = true
		if a.res.Incomplete {
			return
		}
		for _, p := range []string{dir + mod + ".py", dir + mod + "/__init__.py"} {
			a.imported(p, "imported by setup.py")
		}
	}
	for _, m := range rePyModule.FindAllSubmatch(text, mostModules) {
		if a.res.Incomplete {
			return
		}
		mod := strings.ReplaceAll(string(m[1]), ".", "/")
		for _, p := range []string{dir + mod + ".py", dir + "src/" + mod + ".py", dir + mod + "/__main__.py"} {
			a.imported(p, "started by setup.py")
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
	text, most := bytes.Join(e.Texts(), []byte("\n")), -1
	if a.simple {
		text, most = e.Data, 20
	}
	for i, l := range strings.Split(string(text), "\n") {
		if a.res.Incomplete {
			return
		}
		if !strings.HasPrefix(l, "import ") && !strings.HasPrefix(l, "import\t") {
			continue
		}
		a.runs(e.Path, "runs on every Python start")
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
		for _, m := range reLiteralImport.FindAllStringSubmatch(code, most) {
			mods = append(mods, m[1])
		}
		for _, m := range rePthImport.FindAllStringSubmatch(code, most) {
			mods = append(mods, strings.Split(m[1], ",")...)
		}
		for _, m := range mods {
			if !a.simple && !a.afford(len(dir)+len(m)) {
				return
			}
			mod := dir + strings.ReplaceAll(strings.TrimSpace(m), ".", "/")
			for _, f := range []string{mod + ".py", mod + "/__init__.py"} {
				a.imported(f, "imported on every Python start")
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
	switch p {
	case ".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".cursor/hooks.json", ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".vscode/tasks.json":
	default:
		return // there can be many links to a large file
	}
	read, text := func(v any) error { return readJSON(e.Text(), v) }, string(bytes.Join(e.Texts(), []byte("\n")))
	if a.simple {
		read, text = func(v any) error { return json.Unmarshal(e.Data, v) }, string(e.Data)
	}
	// A server or a tool in a repository is often large. That alone is no reason to stop.
	a.lenient = true
	defer func() { a.lenient = false }()
	auto := func(rule, title, cmd string) {
		sev := Medium
		caps, _ := scan([]byte(cmd))
		if caps.any(capNetwork | capPipeShell | capDecodeExec | capCredFile | capEnvHarvest | capDestructive | capAgentTamper) {
			sev = High
		}
		a.add(Finding{Rule: rule, Title: title, Category: "auto-execution", Severity: sev, Confidence: Structural,
			Basis: "observed", Path: p, Excerpt: cmd, Fix: "Review the configuration before opening the project."})
		a.follow("", cmd, "started by project configuration")
	}
	switch {
	case p == ".claude/settings.json" || p == ".claude/settings.local.json" || p == ".codex/hooks.json" || p == ".cursor/hooks.json":
		var v any
		if read(&v) != nil {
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
		if read(&v) == nil {
			for _, cmd := range commandsIn(v) {
				auto("agent.mcp", "repository defines an MCP server that starts a command", cmd)
			}
		}
	case p == ".vscode/tasks.json" && strings.Contains(text, "folderOpen"):
		auto("editor.autorun", "opening this folder in an editor runs a task", text)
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
