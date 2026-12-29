// Package hook connects coding agents to the gateway.
//
// Hooks are guidance and guard rails, not a boundary: an agent that sets out to
// evade them can. Enforced mode exists for that case.
package hook

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

type action int

const (
	allow action = iota
	// human needs a person: ask where that works, otherwise deny.
	human
	deny
)

type ruling struct {
	act    action
	reason string
	// acquires is true if the command looks like it downloads software.
	acquires bool
	// notes tell the agent about acquisitions the gateway cannot inspect.
	notes []string
}

var proxyVars = regexp.MustCompile(`^(?i:https?_proxy|all_proxy|no_proxy|npm_config_(?:https_)?proxy|npm_config_noproxy)$`)

const bypassMsg = "This would route a download around landwaiter's inspection. Run the command without changing proxy or certificate settings. If a download is refused, use the reason given to choose a safer alternative."

// judge decides about one shell command.
func judge(cmd string, trusted func(host, path string) bool) ruling {
	var r ruling
	judgeInto(&r, cmd, trusted, 0)
	return r
}

func (r *ruling) raise(a action, reason string) {
	if a > r.act {
		r.act, r.reason = a, reason
	}
}

func judgeInto(r *ruling, cmd string, trusted func(host, path string) bool, depth int) {
	if strings.Contains(cmd, ".landwaiter/") {
		r.raise(human, "Landwaiter's own policy, approvals and certificates belong to the user.")
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(cmd), "")
	if err != nil {
		// Unparseable here may still run in the user's shell, so judge the text.
		r.acquires = reAcquire.MatchString(cmd)
		if reBypassText.MatchString(cmd) {
			r.raise(deny, bypassMsg)
		}
		return
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Assign:
			if n.Name != nil && proxyVars.MatchString(n.Name.Value) {
				r.raise(deny, bypassMsg)
			}
		case *syntax.CallExpr:
			var args []string
			for _, w := range n.Args {
				args = append(args, literal(w))
			}
			judgeCall(r, args, trusted, depth)
		}
		return true
	})
}

var (
	reAcquire    = regexp.MustCompile(`\b(?:npm|npx|pnpm|pnpx|yarn|bunx?|pip3?|uvx?|pipx|poetry|pdm|cargo|gem|composer|curl|wget|git)\b`)
	reBypassText = regexp.MustCompile(`(?i)\b(?:https?_proxy|all_proxy|no_proxy)=|--noproxy|--no-proxy|\bunset\b[^\n;]*_proxy`)
)

// literal returns the static text of a word; dynamic parts become "\x00".
func literal(w *syntax.Word) string {
	var b strings.Builder
	var parts func([]syntax.WordPart)
	parts = func(ps []syntax.WordPart) {
		for _, p := range ps {
			switch p := p.(type) {
			case *syntax.Lit:
				b.WriteString(strings.ReplaceAll(p.Value, `\`, ""))
			case *syntax.SglQuoted:
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				parts(p.Parts)
			default:
				b.WriteByte(0)
			}
		}
	}
	parts(w.Parts)
	return b.String()
}

func judgeCall(r *ruling, args []string, trusted func(host, path string) bool, depth int) {
	// sudo -u root landwaiter stop: which options take a value does not matter here.
	if len(args) > 0 && slices.Contains([]string{"sudo", "doas"}, path.Base(args[0])) {
		if i := slices.IndexFunc(args, func(a string) bool { return path.Base(a) == "landwaiter" }); i > 0 {
			judgeCall(r, args[i:], trusted, depth)
		}
	}
	args = unwrap(r, args)
	if len(args) == 0 {
		return
	}
	name, rest := path.Base(args[0]), args[1:]
	has := func(opts ...string) bool {
		return slices.ContainsFunc(rest, func(a string) bool {
			return slices.ContainsFunc(opts, func(o string) bool { return a == o || strings.HasPrefix(a, o+"=") })
		})
	}
	sub := ""
	for _, a := range rest {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	switch name {
	case "sh", "bash", "zsh", "dash", "eval":
		if depth < 4 {
			for i, a := range rest {
				if name == "eval" || i > 0 && strings.HasPrefix(rest[i-1], "-") && strings.HasSuffix(rest[i-1], "c") {
					judgeInto(r, a, trusted, depth+1)
				}
			}
		}
	case "unset":
		if slices.ContainsFunc(rest, proxyVars.MatchString) {
			r.raise(deny, bypassMsg)
		}
	case "landwaiter":
		switch sub {
		case "approve", "revoke", "stop", "init", "policy", "serve", "start", "update":
			r.raise(human, "Only the user may change what landwaiter permits.")
		case "exec", "run":
			for _, from := range []string{sub, "--"} { // the first -- can belong to the command
				if i := slices.Index(rest, from); i >= 0 && depth < 4 {
					judgeCall(r, rest[i+1:], trusted, depth+1)
				}
			}
		}
	case "curl", "wget":
		r.acquires = true
		if has("--noproxy", "--no-proxy", "--proxy", "-x", "--preproxy", "--socks5", "--socks5-hostname", "-k", "--insecure", "--no-check-certificate", "--cacert") {
			r.raise(deny, bypassMsg)
		}
	case "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "uv", "uvx", "pipx", "poetry", "pdm", "cargo":
		r.acquires = true
		if has("--proxy", "--https-proxy", "--noproxy", "--strict-ssl", "--trusted-host", "--allow-insecure-host") {
			r.raise(deny, bypassMsg)
		}
	case "python", "python3":
		if len(rest) > 1 && rest[0] == "-m" && rest[1] == "pip" {
			judgeCall(r, rest[1:], trusted, depth)
		}
	case "git":
		judgeGit(r, rest, trusted)
	case "gh":
		if len(rest) > 1 && rest[0] == "release" && rest[1] == "download" {
			r.raise(deny, "Landwaiter cannot inspect downloads made by gh. Fetch the release asset with curl -LO and its https URL instead.")
		}
	case "brew", "docker", "podman", "gem", "composer", "go", "apt", "apt-get", "dnf":
		if slices.Contains([]string{"install", "pull", "run", "get", "require", "upgrade"}, sub) {
			r.notes = append(r.notes, name+" "+sub+" is not inspected by this version of landwaiter.")
		}
	}
}

func judgeGit(r *ruling, rest []string, trusted func(host, path string) bool) {
	sub := ""
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "-c" || a == "-C" || a == "--git-dir" || a == "--work-tree" {
			if i+1 < len(rest) && a == "-c" && regexp.MustCompile(`(?i)^(?:http\..*(?:proxy|sslverify|sslcainfo)|remote\..*\.proxy)`).MatchString(rest[i+1]) {
				r.raise(deny, bypassMsg)
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		sub, rest = a, rest[i+1:]
		break
	}
	switch sub {
	case "clone", "fetch", "pull", "submodule", "ls-remote":
		r.acquires = true
	}
	if sub != "clone" && sub != "submodule" {
		return
	}
	for _, a := range rest {
		if host, p, ok := sshRemote(a); ok && !trusted(host, p) {
			r.raise(deny, "Landwaiter cannot inspect git over SSH. Use https://"+safeLabel(host+p)+" instead. For the user's own private repositories, the user can add the owner to trusted_sources in the landwaiter policy.")
		}
	}
}

var (
	reSCP = regexp.MustCompile(`^(?:[\w.-]+@)?([\w.-]+\.[\w-]+):([^/\\].*)$`)
	reSSH = regexp.MustCompile(`^(?:ssh|git|git\+ssh)://(?:[\w.-]+@)?([\w.-]+)(?::\d+)?(/.*)$`)
)

func sshRemote(a string) (host, p string, ok bool) {
	if m := reSSH.FindStringSubmatch(a); m != nil {
		return strings.ToLower(m[1]), m[2], true
	}
	if m := reSCP.FindStringSubmatch(a); m != nil {
		return strings.ToLower(m[1]), "/" + m[2], true
	}
	return "", "", false
}

// unwrap removes prefixes such as sudo and env that run another command.
func unwrap(r *ruling, args []string) []string {
	for len(args) > 0 {
		switch path.Base(args[0]) {
		case "sudo", "doas":
			// sudo drops the environment that routes traffic to the gateway.
			inner := args[1:]
			for len(inner) > 0 && strings.HasPrefix(inner[0], "-") {
				inner = inner[1:]
			}
			if len(inner) > 0 && reAcquire.MatchString(path.Base(inner[0])) {
				r.raise(deny, "sudo removes landwaiter's inspection settings and gives installation scripts root access. Install without sudo, for example into a virtual environment or the project directory.")
			}
			args = inner
		case "env":
			args = args[1:]
			for len(args) > 0 && (strings.HasPrefix(args[0], "-") || strings.Contains(args[0], "=")) {
				k, _, _ := strings.Cut(args[0], "=")
				if args[0] == "-i" || args[0] == "-" || args[0] == "--ignore-environment" || proxyVars.MatchString(k) {
					r.raise(deny, bypassMsg)
				}
				if args[0] == "-u" && len(args) > 1 {
					if proxyVars.MatchString(args[1]) {
						r.raise(deny, bypassMsg)
					}
					args = args[1:]
				}
				args = args[1:]
			}
		case "command", "exec", "nohup", "time", "nice", "builtin", "xargs", "timeout", "gtimeout":
			args = args[1:]
			for len(args) > 0 && (strings.HasPrefix(args[0], "-") || args[0] != "" && args[0][0] >= '0' && args[0][0] <= '9') {
				args = args[1:]
			}
		default:
			return args
		}
	}
	return args
}

// safeLabel reduces attacker-influenced text to characters that cannot carry
// a sentence, because it is shown to a language model.
func safeLabel(s string) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= 120 {
			break
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("@/._:+-", c) {
			b.WriteRune(c)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}
