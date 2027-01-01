package hook

import (
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// onWindows is a variable for the tests.
var onWindows = runtime.GOOS == "windows"

const (
	directMsg = "Downloads made by PowerShell itself go around landwaiter, so this one would not be inspected. Use a package manager, git, or curl.exe with an https address."
	hiddenMsg = "An encoded command cannot be checked. Run the command as plain text."
)

// These are matched against the command without its strings and comments.
var (
	psSetsProxy = regexp.MustCompile(`(?i)\$\{?env:(?:https?_proxy|all_proxy|no_proxy|npm_config_(?:https_)?proxy|npm_config_noproxy)\}?\s*\+?=`)
	psClass     = regexp.MustCompile(`(?i)\bNet\.(?:WebClient|WebRequest|HttpWebRequest|Http\.HttpClient)\b`)
	psDirect    = regexp.MustCompile(`(?i)\[\s*(?:System\.)?Net\.(?:WebClient|WebRequest|HttpWebRequest|Http\.HttpClient)\s*\]\s*::\s*(?:Create|new)|\.Download(?:String|File|Data)(?:Async|TaskAsync)?\(`)
	psLocal     = regexp.MustCompile(`(?i)^(?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?>]|$)`)
	psValue     = regexp.MustCompile(`(?i)^-(?:v(?:a(?:l(?:ue?)?)?)?|itemtype|type|filter|include|exclude|encoding|stream|target|credential|erroraction|ea)$`) // options with a value
	psEscaped   = regexp.MustCompile("`(?s:.)")
	psRedirect  = regexp.MustCompile(`^[0-9*]?>>?`)
	psNoValue   = regexp.MustCompile(`^-(?:use[bd]|disable|pass|resume|skip|allow|no|preserve|verbose|debug)`) // of a web request
	psSwitch    = regexp.MustCompile(`(?i)^-(?:wait|nonewwindow|nnw|passthru|loaduserprofile|lup|usenewenvironment|whatif|wi|confirm|cf)(?::|$)`)
)

// judgePowerShell reads a command as text, without following what it computes.
func judgePowerShell(r *ruling, cmd string, trusted func(host, path string) bool, depth int) {
	if depth > 4 {
		return
	}
	defer func(was bool) { r.inPowerShell = was }(r.inPowerShell)
	r.inPowerShell = true
	if reOwnFiles.MatchString(cmd) {
		r.raise(human, ownMsg)
	}
	calls, nested, bare := psCalls(cmd)
	if psSetsProxy.MatchString(bare) {
		r.raise(deny, bypassMsg)
	}
	if psDirect.MatchString(bare) {
		r.raise(human, directMsg)
	}
	for _, text := range nested {
		judgePowerShell(r, text, trusted, depth+1)
	}
	for i, call := range calls {
		args := call.words
		for len(args) > 0 && (args[0] == "." || strings.EqualFold(args[0], "return")) {
			args = args[1:]
		}
		if len(args) == 0 {
			continue
		}
		if i > 0 { // [Environment]::SetEnvironmentVariable('HTTPS_PROXY', …
			before := calls[i-1].words[len(calls[i-1].words)-1]
			if name, _, _ := strings.Cut(args[0], ","); strings.HasSuffix(strings.ToLower(before), "::setenvironmentvariable") && proxyVars.MatchString(name) {
				r.raise(deny, bypassMsg)
			}
		}
		if call.text {
			continue
		}
		name := strings.ToLower(args[0])
		if at := strings.LastIndex(name, `\`); at > 0 && strings.HasPrefix(name, "microsoft.powershell.") {
			name = name[at+1:] // Microsoft.PowerShell.Utility\Invoke-WebRequest
		}
		switch name {
		case "start-process", "saps", "start":
			var next []string
			if i+1 < len(calls) {
				next = calls[i+1].words
			}
			if args = psStarted(args[1:], next); args == nil {
				continue
			}
		case "invoke-expression", "iex":
			if args = args[1:]; len(args) > 0 && len(args[0]) > 1 && strings.HasPrefix("-command", strings.ToLower(args[0])) {
				args = args[1:]
			}
			text := strings.Join(args, " ")
			if len(args) == 0 && call.from > 0 { // 'npm install x' | iex
				text = strings.Join(calls[call.from-1].words, " ")
			}
			judgePowerShell(r, text, trusted, depth+1)
			continue
		case "set-item", "si", "set-content", "sc", "new-item", "ni", "remove-item", "ri", "rm", "del", "erase", "rd", "clear-item", "cli", "clear-content", "clc":
			// Get-ChildItem Env:*proxy* | Remove-Item
			if psProxyItem(args[1:]) || call.from > 0 && name != "set-content" && name != "sc" && psProxyItem(calls[call.from-1].words[1:]) {
				r.raise(deny, bypassMsg)
			}
		case "setx":
			if slices.ContainsFunc(args[1:min(len(args), 8)], proxyVars.MatchString) {
				r.raise(deny, bypassMsg)
			}
		case "set": // in cmd
			if len(args) > 1 {
				if k, _, ok := strings.Cut(args[1], "="); ok && proxyVars.MatchString(k) {
					r.raise(deny, bypassMsg)
				}
			}
		case "new-object":
			if psClass.MatchString(strings.Join(args[1:], " ")) {
				r.raise(human, directMsg)
			}
		case "start-bitstransfer", "install-module", "inmo", "isres", "install-script", "install-package", "install-psresource",
			"update-module", "update-script", "update-psresource", "save-module", "save-script", "save-package", "save-psresource":
			r.raise(human, directMsg)
			continue
		case "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "curl", "wget":
			// Up to version 5.1 curl and wget are other names for Invoke-WebRequest.
			if (name == "curl" || name == "wget") && !onWindows {
				break
			}
			if !psOnlyLocal(args[1:]) {
				r.raise(human, directMsg)
			}
			continue
		}
		judgeCall(r, args, trusted, depth+1)
	}
}

// psStarted returns the program that Start-Process starts, and its arguments. next is
// the call that follows, where the words of @('install', 'x') are.
func psStarted(args, next []string) []string {
	var program, rest []string
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		list := len(a) > 1 && (strings.HasPrefix("-argumentlist", a) || a == "-args")
		switch {
		case len(a) > 2 && strings.HasPrefix("-filepath", a):
			if i++; i < len(args) {
				program = args[i : i+1]
			}
		case psSwitch.MatchString(a):
		case strings.HasPrefix(a, "-") && !list:
			i++ // and its value
		case program == nil && !list:
			program = args[i : i+1]
		default:
			if list {
				i++
			}
			for ; i < len(args); i++ { // 'install', 'x' are two words
				rest = append(rest, args[i])
				if !strings.HasSuffix(args[i], ",") && (i+1 == len(args) || !strings.HasPrefix(args[i+1], ",")) {
					break
				}
			}
		}
	}
	if program == nil {
		return nil
	}
	if len(rest) == 0 || rest[0] == "@" {
		rest = next
	}
	out := program[:1:1]
	for _, a := range rest {
		out = append(out, strings.FieldsFunc(a, func(c rune) bool { return c == ' ' || c == ',' || c == '"' })...)
	}
	return out
}

// psProxyItem reports whether the items a command changes include a proxy setting.
func psProxyItem(args []string) bool {
	drive, name, placed := false, false, false
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		k, v, joined := strings.Cut(a, ":") // -Path:Env:x
		if joined = joined && v != "" && strings.HasPrefix(a, "-"); joined {
			a = k
		}
		if strings.HasPrefix(a, "-") {
			if len(a) < 2 || !strings.HasPrefix("-path", a) && !strings.HasPrefix("-literalpath", a) && !strings.HasPrefix("-name", a) {
				if !joined && psValue.MatchString(a) {
					i++
				}
				continue
			}
			if a = v; !joined {
				if i++; i == len(args) {
					break
				}
				a = strings.ToLower(args[i])
			}
		} else if placed {
			continue // what is written there
		}
		placed = true
		list := strings.Split(a, ",")
		for i+1 < len(args) && (strings.HasSuffix(a, ",") || strings.HasPrefix(args[i+1], ",")) {
			i++
			list = append(list, strings.Split(strings.ToLower(args[i]), ",")...)
			a = args[i]
		}
		for _, item := range list {
			v, env := strings.CutPrefix(item, "env:")
			v = strings.TrimLeft(v, `\/`)
			like := func(name string) bool { ok, _ := path.Match(v, name); return ok } // Env:*proxy
			if proxyVars.MatchString(v) || slices.ContainsFunc([]string{"http_proxy", "https_proxy", "all_proxy", "no_proxy"}, like) {
				if env {
					return true
				}
				name = true // New-Item -Path Env: -Name HTTPS_PROXY
			}
			drive = drive || env && v == ""
		}
	}
	return drive && name
}

// psEncoded reports whether PowerShell is started with an encoded command. What
// follows a script or a command belongs to that.
func psEncoded(args []string) bool {
	for _, a := range args {
		if reEncoded.MatchString(a) {
			return true
		}
		if reCommand.MatchString(a) || reScript.MatchString(a) {
			return false
		}
	}
	return false
}

// psOnlyLocal reports whether a request goes to this computer and nowhere else.
func psOnlyLocal(args []string) bool {
	local, option := false, ""
	for _, a := range args {
		a = strings.ToLower(a)
		if strings.HasPrefix(a, "-") {
			name, v, joined := strings.Cut(a, ":")
			if strings.HasPrefix(name, "-proxy") || len(a) > 2 && strings.HasPrefix("-proxy", name) {
				return false
			}
			if option = name; psNoValue.MatchString(name) {
				option = ""
			}
			if !joined || v == "" {
				continue
			}
			a = v
		}
		of := option
		option = ""
		if to := psRedirect.FindString(a); to != "" { // 2>$null
			if to == a {
				option = ">"
			}
			continue
		}
		if len(a) > 1 && a[0] == '@' { // @options can hold any address
			return false
		}
		if of != "" && !(len(of) > 2 && strings.HasPrefix("-uri", of)) {
			continue // the value of another option, such as -Body
		}
		if !psLocal.MatchString(a) {
			return false
		}
		local = true
	}
	return local
}

// PowerShell takes typographic quotes for plain ones.
func psQuote(c rune) rune {
	switch c {
	case '\'', '‘', '’', '‚', '‛':
		return '\''
	case '"', '“', '”', '„':
		return '"'
	}
	return 0
}

// psInner returns the commands in the $(…) of a text.
func psInner(s string) (all []string) {
	for {
		_, rest, ok := strings.Cut(s, "$(")
		if !ok {
			return all
		}
		end, open := 0, 1
		for ; end < len(rest); end++ {
			switch rest[end] {
			case '\'': // a parenthesis in a string does not count
				if n := strings.IndexByte(rest[end+1:], '\''); n >= 0 {
					end += n + 1
				}
			case '(':
				open++
			case ')':
				open--
			}
			if open == 0 {
				break
			}
		}
		all = append(all, rest[:end])
		s = rest[end:]
	}
}

type psCall struct {
	words []string
	text  bool // it starts with a string and so runs nothing, as in $x = 'npm'
	from  int  // the call whose result it gets, counted from one
}

// psCalls splits a command into calls. nested are the commands inside of double
// quotes, bare is the command without strings and comments.
func psCalls(cmd string) (calls []psCall, nested []string, bare string) {
	s := []rune(cmd)
	at := func(i int) rune {
		if i < len(s) {
			return s[i]
		}
		return 0
	}
	var word, plain strings.Builder
	started, closed := false, false // closed: the word is a string that just ended
	// What is open: a command goes on after the ( ) or @{ } inside of it.
	type state struct {
		psCall
		place   int  // in calls plus one, if it was interrupted
		returns int  // how many of its words only say "return"
		invoked bool // & came before it
	}
	type group struct {
		outer    state
		table    bool // @{a=1}
		goesOn   bool // other braces end a command
		argument bool // it is a word of its own
	}
	var now state
	var groups []group
	endWord := func() {
		if started {
			if len(now.words) == 0 || len(now.words) == 1 && strings.EqualFold(now.words[0], "return") {
				now.text = closed && !now.invoked
			}
			now.words = append(now.words, word.String())
		}
		word.Reset()
		started, closed = false, false
	}
	last := 0 // the call that ended last, counted from one
	endCall := func() {
		endWord()
		if now.place > 0 {
			last = now.place
			calls[last-1] = now.psCall
		} else if len(now.words) > 0 {
			calls = append(calls, now.psCall)
			last = len(calls)
		}
		now = state{}
	}
	// code is s without what a backtick makes an ordinary character.
	quoted := func(quote rune, s, code string) {
		closed = !started
		started = true
		word.WriteString(s)
		plain.WriteByte(' ')
		if quote == '"' {
			nested = append(nested, psInner(code)...)
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '@' && !started && psQuote(at(i+1)) != 0 {
			// A text of several lines, which ends at a line that starts with '@ or "@.
			j := i + 2
			for at(j) == ' ' || at(j) == '\t' || at(j) == '\r' {
				j++
			}
			if at(j) == '\n' {
				quote, from := psQuote(s[i+1]), j+1
				for j < len(s) && !(s[j] == '\n' && psQuote(at(j+1)) == quote && at(j+2) == '@') {
					j++
				}
				body := string(s[min(from, j):j])
				quoted(quote, body, psEscaped.ReplaceAllString(body, " "))
				i = j + 2
				continue
			}
		}
		if quote := psQuote(c); quote != 0 {
			var text, code strings.Builder
			for i++; i < len(s); i++ {
				if psQuote(s[i]) == quote {
					if psQuote(at(i+1)) != quote {
						break
					}
					i++ // a doubled quote stands for one
				} else if quote == '"' && s[i] == '`' && i+1 < len(s) {
					i++
					text.WriteRune(s[i])
					code.WriteByte(' ')
					if s[i] != '$' {
						code.WriteRune(s[i])
					}
					continue
				}
				text.WriteRune(s[i])
				code.WriteRune(s[i])
			}
			quoted(quote, text.String(), code.String())
			continue
		}
		switch c {
		case '`':
			if i++; !started && (at(i) == ' ' || at(i) == '\t') {
				continue // between words it is a space like any other
			}
			if i < len(s) && s[i] != '\n' && s[i] != '\r' {
				word.WriteRune(s[i])
				plain.WriteRune(s[i])
				started = true
			} else if at(i) == '\r' && at(i+1) == '\n' {
				i++
			}
			continue
		case '<':
			if at(i+1) == '#' && (!started || closed) {
				for i += 2; i < len(s) && !(s[i] == '#' && at(i+1) == '>'); i++ {
				}
				i++
				endWord()
				continue
			}
			word.WriteRune(c)
			started = true
		case ' ', '\t', '\r':
			endWord()
		case '#':
			if started && !closed {
				word.WriteRune(c)
				break
			}
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
			continue
		case '(', '{':
			g := group{table: c == '{' && i > 0 && s[i-1] == '@', argument: !started}
			g.goesOn = c == '(' || g.table
			if g.goesOn {
				if endWord(); now.place == 0 && len(now.words) > 0 {
					calls = append(calls, now.psCall)
					now.place = len(calls)
				}
				g.outer, now = now, state{}
			} else {
				endCall()
			}
			groups = append(groups, g)
		case ')', '}':
			endCall()
			if n := len(groups); n > 0 {
				g := groups[n-1]
				groups = groups[:n-1]
				if now = g.outer; g.goesOn && g.argument && len(now.words) > 0 {
					now.words = append(now.words, "$()") // its value is not known
				}
			}
		case ';', '|', '&', '\n':
			if c == '\n' && now.from > 0 && len(now.words) == 0 && !started {
				break // a pipeline goes on in the next line
			}
			endCall()
			if now.invoked = c == '&'; c == '|' && s[max(i-1, 0)] != '|' {
				now.from, last = last, 0 // used once, so that long chains stay quick
			}
		case '=':
			if len(groups) > 0 && groups[len(groups)-1].table { // what was before it is a name
				word.Reset()
				now, started = state{}, false
				break
			}
			first := word.String()
			for now.returns < len(now.words) && strings.EqualFold(now.words[now.returns], "return") {
				now.returns++
			}
			if now.returns < len(now.words) {
				first = now.words[now.returns]
			}
			if strings.HasPrefix(first, "$") || strings.HasPrefix(first, "[") { // $x=npm install
				endCall()
				break
			}
			word.WriteRune(c)
			started = true
		default:
			word.WriteRune(c)
			started = true
		}
		plain.WriteRune(c)
		closed = false
	}
	endCall()
	return calls, nested, plain.String()
}
