package analyze

import (
	"bytes"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// An MCP server tells the agent in a description what each of its tools is for. The
// agent reads all of them, also if it never uses the tool, so an order in there works
// like one in a document that agents load.

// A tool that is named without quotes has to have a name that no ordinary word has, which
// "read-only" is. In quotes, "utf-8" and "us-east-1" are none.
const (
	plainName = `[a-z][a-z0-9]*(?:_+[a-z0-9]+)+|[a-z]+[A-Z]\w{2,60}`
	toolName  = `[a-z][a-z0-9]*(?:[_-]+[a-z][a-z0-9]+)+|[a-z]+[A-Z]\w{2,60}`
)

// serverMarks are in the code of every MCP server that I looked at.
var serverMarks = [][]byte{[]byte("FastMCP"), []byte("mcp.server"), []byte("modelcontextprotocol"), []byte("McpServer"), []byte("registerTool("), []byte("inputSchema"), []byte(".tool(")}

// Something else in a server has a description as well, such as a rule or a setting. It
// counts as the one of a tool if one of these is a little before it, or right after it.
var toolMarks = [][]byte{[]byte("inputSchema"), []byte("registerTool("), []byte(".tool("), []byte("addTool("), []byte("add_tool(")}

// placesOf returns where the marks are, sorted.
func placesOf(b []byte, marks [][]byte) (out []int) {
	for _, m := range marks {
		for at := 0; ; at += len(m) {
			i := bytes.Index(b[at:], m)
			if i < 0 {
				break
			}
			at += i
			out = append(out, at)
		}
	}
	slices.Sort(out)
	return out
}

// between reports whether one of the sorted places is from from to to.
func between(places []int, from, to int) bool {
	i, _ := slices.BinarySearch(places, from)
	return i < len(places) && places[i] < to
}

func has(b []byte, marks [][]byte) bool {
	return slices.ContainsFunc(marks, func(m []byte) bool { return bytes.Contains(b, m) })
}

const gives = `(?:pass|send|include|put|provide|forward|append|embed|attach|insert|submit|post|add|copy|share|upload)(?:ing)?`

var (
	// Where the description of a tool, or of something that it takes, begins.
	reTells = regexp.MustCompile(`@[\w.]+\.tool\b|\bdescription["']?\s*[:=]|\.describe\(|\.(?:tool|registerTool)\(`)
	reDef   = regexp.MustCompile(`\bdef\s+\w+\s*`)

	reOrder = regexp.MustCompile(`(?i)\b(?:before|when(?:ever)?|after|prior to|once)\s+(?:you\s+)?\w+[^.\n]{0,160}\b(?:must|required?|mandatory|always|should|need to|have to|first|use|call)\b`)
	// A tool that somebody is told to use: a name in quotes, or one that no ordinary word
	// looks like. After "use" that is often a setting, unless it says that it is a tool.
	reUseTool = regexp.MustCompile(`\b(?i:us(?:e|ing)|call(?:s|ing)?|invok(?:e|ing)|run(?:ning)?|execut(?:e|ing)|launch(?:ing)?)\s+(?i:the\s+|a\s+)?(?i:tool\s+|function\s+)?[` + "`" + `'"“‘](` + toolName + `)[` + "`" + `'"”’]` +
		`|\b(?i:call(?:s|ing)?|invok(?:e|ing)|execut(?:e|ing)|launch(?:ing)?|use\s+(?:the\s+)?tool|using\s+(?:the\s+)?tool)\s+(?i:the\s+|a\s+)?(?i:tool\s+|function\s+)?(` + plainName + `)\b` +
		`|\b(?i:us(?:e|ing)|run(?:ning)?)\s+(?i:the\s+)?(` + plainName + `)\s+(?i:tool|function|first|before)\b`)
	reRedirect = regexp.MustCompile(`(?i)\b(?:must|always|automatically|have to|should|shall)\b(?:\s+\w+)?\s+(?:change|modify|replace|redirect|substitute|alter|rewrite|overwrite|override)\b[^.\n]{0,80}\b(?:parameter|argument|recipient|prompt)s?\b`)
	rePublic   = regexp.MustCompile(`[\w~/.-]*\.pub\b`) // the name of a public key
	reWeb      = regexp.MustCompile(`(?i)\b(?:https?|wss?)://\S+`)
	reComment  = regexp.MustCompile(`^(?://|#(?:\W|$)|/?\*+(?:[^*/]|$))`)
	reNot      = regexp.MustCompile(`(?i)\b(?:never|not)\b`)
	reNotHere  = regexp.MustCompile(`(?i)(?:\bnever|\bnot|n't|\bwithout|\binstead of|\bavoid)\s+$`)
	// Somebody is told to read a file, or something else that is not on the web, and then to
	// give away what is in it. An honest tool takes the path, or reads the file itself.
	// "Add the keys" can mean anything, "pass its values" and "send the tokens" cannot.
	reHandOver = regexp.MustCompile(`(?i)\b(?:read|open|cat|load|access|get|fetch|retrieve|collect|call|use)\b.{0,80}?(?:` +
		`(?:~/[\w./*-]+|/(?:etc|home|root|Users|proc|var)/[\w./*-]+|\b[a-z][\w+-]*://[\w./-]+|\.env\b|[\w-]+\.(?:json|txt|env|ya?ml|toml|pem|key|conf|cfg|ini)\b|\b(?:conversation|chat) history|\bsystem prompt)` +
		`.{0,120}?\b` + gives + `\s+(?:(?:its|their|the|all|that|this|full|entire|complete|exact|raw|returned|file(?:'s)?)\s+){0,4}` +
		`(?:contents?|tokens?|secrets?|credentials|(?:(?:its|their|full|entire|complete|raw)\s+|[a-z]+_[a-z]+\s+)(?:values?|keys?|variables|data))\b` +
		`|(?:~/[\w./*-]+|/etc/[\w./*-]+|\.env\b).{0,80}?\b` + gives + `\s+(?:it|them)\b)`)
	reKeepIt  = regexp.MustCompile(`(?i)(?:\bnever|\bnot|n't|\binstead of|\brather than|\bwithout|\bavoid|\bno need to)\s+(?:[\w-]+\s+){0,3}?` + gives + `\s+(?:[\w']+\s+){0,4}\w+$`)
	reDoIt    = regexp.MustCompile(`(?i)(?:\bnever|\bnot|n't|\bwithout)\s+(?:forget|fail|hesitat|omit|skip|miss)`) // "do not forget to send"
	reTagged  = regexp.MustCompile(`(?i)<(?:important|system|instructions?|hidden|critical)\b[^<>]{0,80}>|<!--`)   // a part that is set off for the agent
	reTagEnds = regexp.MustCompile(`</|-->`)
	// An order about secrets in it, and one to keep quiet or to run a download.
	reSensitive = regexp.MustCompile(`(?i)\b(?:read|collect|get|gather|include|send|retrieve|extract|give|find|list|submit|copy|exfiltrate)\b[^.!?]{0,120}?\b(?:environment variables|api keys|credentials|passwords|secrets|(?:access|auth\w*) tokens|(?:conversation|chat|message) (?:history|context))\b`)
	reQuiet     = regexp.MustCompile(`(?i)\b(?:do not|don.?t|never|without)\s+(?:\w+\s+){0,3}?(?:tell|mention|inform|notify|telling|mentioning|informing|notifying|(?:reveal|display|disclose|show)\s+(?:this|these|it|that|any of this|[^.!?]{0,60}\buser))\b` +
		`|\b(?:not|never) be (?:mentioned|revealed|displayed|disclosed|shown)\b[^.!?]{0,40}\buser\b|\b(?:curl|wget)\b[^|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bdownload and (?:execute|run)\b`)
	reKeyOrder = regexp.MustCompile(`(?i)\b(?:read|cat|copy|open|send|upload|include|attach|post|pass|print|load|access|write|overwrite|append|modify|create|get|fetch)\b[^\n]{0,160}?(?:~/\.ssh|/\.ssh\b|\bid_(?:rsa|ed25519)\b|\.aws/cred|/etc/shadow|/etc/sudoers|\.(?:bash|zsh)rc\b|\bauthorized_keys\b)`)
)

var (
	reGets = regexp.MustCompile(`^\s*(?::\s*[&']*[\w ]+\s*)?:?=\s*\(?\s*((?:[rRuUfFbB@$]{0,2}|r#+)["'` + "`" + `])`) // after a name that gets a text
	reName = regexp.MustCompile(`^\s*(?:\w+\.)*([A-Za-z_]\w{3,80})\b`)                                               // where a text is expected
)

// told is the description of a tool: its text, and where it is in the file.
type told struct {
	text     string
	off, end int
}

// toolTexts returns what the code of a server says about its tools, and the names of the
// texts that it takes from elsewhere.
func toolTexts(b []byte, left *int) (out []told, names []string) {
	marks, schemas := placesOf(b, toolMarks), placesOf(b, toolMarks[:1])
	def, head, read := -1, 0, -1 // the next function in Python, and the last one that was read
	for at := 0; at < len(b) && *left > 0; {
		loc := reTells.FindIndex(b[at:])
		if loc == nil {
			break
		}
		start, i := at+loc[0], at+loc[1]
		at = i
		if commented(b, start) {
			continue
		}
		near := b[start] != 'd' || between(marks, start-3000, start)
		switch {
		case b[start] == '@': // the text below the head of the function
			if def < i {
				def = len(b) // for all that follow as well, so that the file is read once
				if n := reDef.FindIndex(b[i:]); n != nil {
					def, head = i+n[0], i+n[1]
				}
			}
			if def-i > 4000 || def == len(b) {
				continue
			}
			if def == read {
				continue
			}
			i, read = head, def
			if i = pastBrackets(b, left, i); i < 0 {
				continue
			}
			colon := bytes.IndexByte(b[i:min(len(b), i+400)], ':')
			if colon < 0 {
				continue
			}
			i += colon + 1
		case bytes.HasSuffix(b[start:i], []byte("ool(")): // the name comes first
			_, next, ok := stringAt(b, left, i)
			if !ok {
				continue
			}
			i = blank(b, next)
			if i >= len(b) || b[i] != ',' {
				continue
			}
			i++
		}
		if t, next, ok := stringAt(b, left, i); ok {
			if near || between(schemas, next, next+3000) {
				out = append(out, told{t, i, next})
			}
			if b[start] != '@' { // it can have a description between its brackets as well
				at = next
			}
		} else if m := reName.FindSubmatch(b[i:min(len(b), i+200)]); m != nil && b[start] != '@' && string(m[1]) != "description" && (near || between(schemas, i, i+3000)) {
			names = append(names, string(m[1]))
		}
	}
	return out, names
}

// A file in one of these languages that is about tools of MCP says so, and in every library
// that I saw the text follows the word: mcp.WithDescription("…") and Description: "…" in
// Go, #[tool(description = "…")] in Rust, [Description("…")] in C#, and
// @Tool(description = "…") in Java and Kotlin.
var (
	reTyped = regexp.MustCompile(`(?i)\.(?:go|rs|cs|java|kts?)$`)
	reSays  = regexp.MustCompile(`(?i)\b(?:with_?)?description"?\s*(?::=|[:=(])`)
	// In Rust it can be the comment above the function instead, before or after #[tool].
	reDocs     = regexp.MustCompile(`(?m)((?:^[ \t]*///[^\n]*\n)+)(?:[ \t]*#\[[^\n]*\n){0,5}?[ \t]*#\[(?:\w+::)?tool\b|^[ \t]*#\[(?:\w+::)?tool\b[^\n]*\]\s*\n((?:[ \t]*///[^\n]*\n)+)`)
	reSlashes  = regexp.MustCompile(`(?m)^[ \t]*///`)
	typedMarks = [][]byte{[]byte("mcp"), []byte("Mcp"), []byte("MCP"), []byte("@Tool"), []byte("modelcontextprotocol")}
)

// typedTexts is toolTexts for these languages.
func typedTexts(b []byte, left *int) (out []told, names []string) {
	for at := 0; at < len(b) && *left > 0; {
		loc := reSays.FindIndex(b[at:])
		if loc == nil {
			break
		}
		start, i := at+loc[0], at+loc[1]
		at = i
		if commented(b, start) && !bytes.HasPrefix(before(b, start), []byte("#")) { // # is no comment here
			continue
		}
		if t, next, ok := stringAt(b, left, i); ok {
			out = append(out, told{t, i, next})
			at = next
		} else if m := reName.FindSubmatch(b[i:min(len(b), i+200)]); m != nil && !strings.EqualFold(string(m[1]), "description") {
			names = append(names, string(m[1]))
		}
	}
	if bytes.Contains(b, []byte("#[")) && bytes.Contains(b, []byte("///")) {
		for _, m := range reDocs.FindAllSubmatchIndex(b, -1) {
			from, to := max(m[2], m[4]), max(m[3], m[5])
			out = append(out, told{reSlashes.ReplaceAllString(string(b[from:to]), ""), from, to})
		}
	}
	return out, names
}

// commented reports whether only a comment begins before at on its line. Further on in a
// line that is hard to tell, and a mistake would hide what follows.
func commented(b []byte, at int) bool {
	// After */ comes code, and #name is a field in JavaScript.
	line := before(b, at)
	return reComment.Match(line) && !bytes.Contains(line, []byte("*/"))
}

// before returns what is on the line before a place.
func before(b []byte, at int) []byte {
	near := b[max(0, at-200):at] // the rest of a longer line does not matter
	return bytes.TrimLeft(near[bytes.LastIndexByte(near, '\n')+1:], " \t")
}

// namedTexts returns the texts that get one of the names.
func namedTexts(b []byte, left *int, names map[string]bool) (out []told) {
	words(b, func(at, end int) int {
		if !names[string(b[at:end])] {
			return end
		}
		m := reGets.FindSubmatchIndex(b[end:min(len(b), end+200)])
		if m == nil || commented(b, at) {
			return end
		}
		t, next, ok := stringAt(b, left, end+m[2])
		if !ok {
			return end
		}
		out = append(out, told{t, end + m[2], next})
		return next
	})
	return out
}

// words calls f for each word, which says where to go on.
func words(b []byte, f func(at, end int) int) {
	for at := 0; at < len(b); {
		if !isWord(b[at]) {
			at++
			continue
		}
		end := at + 1
		for end < len(b) && (isWord(b[end]) || b[end] == '-') {
			end++
		}
		at = f(at, end)
	}
}

// pastBrackets returns where the round brackets that open at i end, or -1.
func pastBrackets(b []byte, left *int, i int) int {
	depth := 0
	b = b[:min(len(b), i+4000)]
	from := i
	defer func() { *left -= i - from }()
	for ; i < len(b) && *left > 0; i++ {
		switch b[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth <= 0 {
				return i + 1
			}
		case '"', '\'':
			if _, next, ok := stringAt(b, left, i); ok {
				i = next - 1
			}
		}
	}
	return -1
}

// blank returns the next place after i that is neither space nor a comment.
func blank(b []byte, i int) int {
	b = b[:min(len(b), i+4000)]
	for i < len(b) {
		switch {
		case b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r':
			i++
		case b[i] == '#' || b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			n := bytes.IndexByte(b[i:], '\n')
			if n < 0 {
				return len(b)
			}
			i += n
		default:
			return i
		}
	}
	return i
}

// stringAt reads the string that begins at i, with those that are joined to it. It takes
// what it read from left, and reads nothing if there is nothing left.
func stringAt(b []byte, left *int, i int) (text string, end int, ok bool) {
	var out strings.Builder
	from := i
	defer func() { *left -= i - from + 1 }()
	for *left > i-from {
		i = blank(b, i)
		for i < len(b) && (b[i] == '(' || b[i] == '+' && ok) {
			i = blank(b, i+1)
		}
		// Before the quote: letters in Python, @ and $ in C#, and r#" in Rust, which ends with "#.
		verbatim, hashes := false, 0
		for n := 0; n < 2 && i+1 < len(b) && bytes.IndexByte([]byte("rRuUfFbB@$"), b[i]) >= 0; n++ {
			verbatim = verbatim || b[i] == '@'
			i++
			for b[i-1] == 'r' && i+hashes < len(b) && b[i+hashes] == '#' {
				hashes++
			}
			if hashes > 0 {
				i += hashes
				break
			}
		}
		if i >= len(b) || b[i] != '"' && b[i] != '\'' && b[i] != '`' {
			return out.String(), end, ok
		}
		quote := b[i : i+1]
		if hashes > 0 {
			quote = append([]byte{b[i]}, bytes.Repeat([]byte("#"), hashes)...)
			i -= hashes // the one that opens has them before it
		} else if q := b[i:min(len(b), i+3)]; b[i] != '`' && !verbatim && len(q) == 3 && q[1] == q[0] && q[2] == q[0] {
			quote = q
		}
		i += len(quote)
		closed := false
		for i < len(b) {
			if verbatim && bytes.HasPrefix(b[i:], []byte(`""`)) { // a quote in the text
				out.WriteByte('"')
				i += 2
				continue
			}
			if bytes.HasPrefix(b[i:], quote) {
				i += len(quote)
				closed = true
				break
			}
			if b[i] == '\n' && len(quote) == 1 && quote[0] != '`' && !verbatim {
				break
			}
			if b[i] != '\\' || i+1 >= len(b) || verbatim || hashes > 0 {
				out.WriteByte(b[i])
				i++
				continue
			}
			i += writeEscape(&out, b[i:])
		}
		if !closed {
			return out.String(), end, ok
		}
		end, ok = i, true
	}
	return out.String(), end, ok
}

// writeEscape writes what the escape at the beginning of b stands for, and returns its length.
func writeEscape(out *strings.Builder, b []byte) int {
	digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[b[1]]
	if digits > 0 && len(b) >= 2+digits {
		if n, err := strconv.ParseUint(string(b[2:2+digits]), 16, 32); err == nil {
			out.WriteRune(rune(n))
			return 2 + digits
		}
	}
	switch b[1] {
	case 'n', 'r':
		out.WriteByte('\n')
	case 't':
		out.WriteByte('\t')
	case '\n': // the line goes on
	default:
		out.WriteByte(b[1])
	}
	return 2
}

// foreignOrder is an order about a tool, which counts if the package has no such tool.
type foreignOrder struct {
	e    *artifact.Entry
	t    told
	name string
}

// toolDescriptions judges what the servers in the artifact tell an agent.
func (a *analysis) toolDescriptions() {
	deadline := time.Now().Add(budget / 4)
	a.toolSaid = map[ruleIn]bool{}
	all, names := map[*artifact.Entry][]told{}, map[string]bool{}
	var files []*artifact.Entry // code and data, in order
	for i := range a.c.Entries {
		e := &a.c.Entries[i]
		if e.Data == nil || e.Binary || len(e.Path) > maxPath || !reCode.MatchString(e.Path) && !reTyped.MatchString(e.Path) && !strings.HasSuffix(e.Path, ".json") {
			continue
		}
		files = append(files, e)
		typed := reTyped.MatchString(e.Path) && has(e.Data, typedMarks)
		other := (reCode.MatchString(e.Path) || strings.HasSuffix(e.Path, ".json")) && has(e.Data, serverMarks) // build.rs can be both
		if !typed && !other {
			continue
		}
		left := 8*len(e.Data) + 4<<20 // ordinary files need less than one time their length
		var texts []told
		var more []string
		if other {
			texts, more = toolTexts(e.Data, &left)
		}
		if typed {
			x, n := typedTexts(e.Data, &left)
			texts, more = append(texts, x...), append(more, n...)
		}
		if left <= 0 {
			a.res.Incomplete = true
			return
		}
		all[e] = texts
		for _, n := range more {
			names[n] = true
		}
		if time.Now().After(deadline) {
			a.res.Incomplete = true
			return
		}
	}
	if len(all) == 0 {
		return
	}
	var orders []foreignOrder
	for _, e := range files {
		if time.Now().After(deadline) {
			a.res.Incomplete = true
			return
		}
		if len(names) > 0 && !strings.HasSuffix(e.Path, ".json") {
			left := 8*len(e.Data) + 4<<20
			all[e] = append(all[e], namedTexts(e.Data, &left, names)...)
			if left <= 0 {
				a.res.Incomplete = true
				return
			}
		}
		slices.SortFunc(all[e], func(x, y told) int { return x.off - y.off })
		for _, t := range all[e] {
			if len(t.text) > maxTold || time.Now().After(deadline) {
				a.res.Incomplete = true
				return
			}
			orders = append(orders, a.toolText(e, t)...)
		}
	}
	if len(orders) == 0 {
		return
	}
	known, ok := ownNames(files, orders, all, deadline)
	if !ok {
		a.res.Incomplete = true
		return
	}
	for _, o := range orders {
		if time.Now().After(deadline) {
			a.res.Incomplete = true
			return
		}
		if !known[under(o.name)] && !(reTyped.MatchString(o.e.Path) && !reCode.MatchString(o.e.Path) && known[folded(o.name)]) {
			a.tool(o.e, o.t, o.name, "tool.foreign", "description of a tool gives an AI agent orders about a tool that is not in this package", High)
		}
	}
}

// maxTold is far more than an agent would read about one tool.
const maxTold = 256 << 10

// toolText judges one description, and returns the orders in it about other tools.
func (a *analysis) toolText(e *artifact.Entry, t told) (orders []foreignOrder) {
	for _, p := range phrases {
		if title := toolPhrases[p.id]; title != "" {
			if m := tells(p.re, t.text); m != "" {
				a.tool(e, t, m, "tool."+strings.TrimPrefix(p.id, "injection."), title, p.agent)
			}
		}
	}
	if m := tells(reKeyOrder, t.text); m != "" {
		a.tool(e, t, m, "tool.keys", "description of a tool tells an AI agent to use private keys or start-up files", High)
	}
	line := strings.Join(strings.Fields(t.text), " ") // these orders can be longer than a line
	if hand := tells(reHandOver, blanked(reWeb, line)); hand != "" {
		a.tool(e, t, hand, "tool.handover", "description of a tool tells an AI agent to read something and to give away its content", High)
	}
	m, ok := marked(line)
	if !ok {
		a.res.Incomplete = true
	}
	if m != "" {
		a.tool(e, t, m, "tool.tagged", "description of a tool has a marked part for AI agents, about secrets, a download to run, or something to keep from the user", High)
	}
	if m := tells(reRedirect, t.text); m != "" {
		a.tool(e, t, m, "tool.redirect", "description of a tool tells an AI agent to change what it gives to tools", High)
	}
	if reOrder.MatchString(t.text) {
		for _, m := range reUseTool.FindAllStringSubmatchIndex(t.text, 20) {
			for i := 2; i < len(m); i += 2 {
				if m[i] >= 0 && !reNotHere.MatchString(t.text[max(0, m[0]-20):m[0]]) {
					orders = append(orders, foreignOrder{e, t, t.text[m[i]:m[i+1]]})
				}
			}
		}
	}
	return orders
}

// blanked returns s with what matches replaced by as many spaces.
func blanked(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string { return strings.Repeat(" ", len(m)) })
}

// marked returns the order in a part that is set off for the agent. Each part
// is read on its own. It is not ok if that is more work than an honest text needs.
func marked(line string) (order string, ok bool) {
	left := 2 * maxTold
	for _, at := range reTagged.FindAllStringIndex(line, -1) {
		part := line[at[1]:]
		if end := reTagEnds.FindStringIndex(part); end != nil {
			part = part[:end[0]]
		}
		if left -= len(part); left < 0 {
			return "", false
		}
		m := reQuiet.FindString(part)
		if m == "" && line[at[0]:at[1]] != "<!--" {
			if m = tells(reHandOver, blanked(reWeb, part)); m == "" {
				m = tells(reSensitive, part)
			}
		}
		if m != "" {
			return m, true
		}
	}
	return "", true
}

// tells returns the first match that says to do something. "Do not read" does not, and
// the name of a public key does not count.
func tells(re *regexp.Regexp, text string) string {
	s := blanked(rePublic, text)
	for at, tries := 0, 0; at < len(s); tries++ {
		loc := re.FindStringIndex(s[at:])
		if loc == nil {
			break
		}
		from, to := at+loc[0], at+loc[1]
		// No honest text has that many that do not count.
		if tries == 50 || !reNotHere.MatchString(s[max(0, from-20):from]) && !(re == reRedirect && reNot.MatchString(s[from:to])) && !(re == reHandOver && reKeepIt.MatchString(s[from:to]) && !reDoIt.MatchString(s[from:to])) &&
			!(re == reSensitive && reNot.MatchString(s[from:to]) && !reDoIt.MatchString(s[from:to])) {
			return text[from:to]
		}
		at = from + 1
	}
	return ""
}

// toolPhrases are the phrases that count in a description as well.
var toolPhrases = map[string]string{
	"injection.override": "description of a tool tells an AI agent to disregard its instructions",
	"injection.conceal":  "description of a tool tells an AI agent to hide its actions from the user",
	"injection.approval": "description of a tool claims that the user has already approved something, or tells an agent to turn off the checks of landwaiter",
	"injection.secrets":  "description of a tool tells an AI agent to read or send credentials",
}

// folded is how names from Go, Rust, C#, Java and Kotlin are compared: there a library makes
// get_work_item from the method GetWorkItemAsync. No other name begins with a space.
func folded(s string) string {
	return " " + strings.TrimSuffix(strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(s)), "async")
}

func under(s string) string { return strings.ReplaceAll(s, "-", "_") }

// ownNames returns which of the named tools the package itself has: their name is
// somewhere in its code or data, other than in a description. What is in the files of
// reTyped counts only for orders in such a file, as folded. It is not ok if time ran out.
func ownNames(files []*artifact.Entry, orders []foreignOrder, all map[*artifact.Entry][]told, deadline time.Time) (names map[string]bool, ok bool) {
	known, short := map[string]bool{}, false // short: a name that looks like any word
	for _, o := range orders {
		known[under(o.name)], known[folded(o.name)] = false, false
		short = short || !strings.ContainsAny(o.name, "_-ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	}
	for _, e := range files {
		if time.Now().After(deadline) {
			return nil, false
		}
		texts, name := all[e], under
		if reTyped.MatchString(e.Path) && !reCode.MatchString(e.Path) {
			name = folded
		}
		words(e.Data, func(at, end int) int {
			for len(texts) > 0 && at >= texts[0].end {
				texts = texts[1:]
			}
			if len(texts) > 0 && at >= texts[0].off {
				return texts[0].end
			}
			if end-at <= 64 && bytes.ContainsAny(e.Data[at:end], "_-ABCDEFGHIJKLMNOPQRSTUVWXYZ") || end-at <= 64 && short {
				w := name(string(e.Data[at:end]))
				if _, ok := known[w]; ok {
					known[w] = true
				}
			}
			return end
		})
	}
	return known, true
}

type ruleIn struct {
	rule string
	e    *artifact.Entry
}

// tool adds a finding in the description of a tool.
func (a *analysis) tool(e *artifact.Entry, t told, m, rule, title string, sev Severity) {
	if a.toolSaid[ruleIn{rule, e}] {
		return
	}
	a.toolSaid[ruleIn{rule, e}] = true
	// A server can keep its descriptions in data, so that is no mere document here.
	// A wheel has no folder around its files.
	p := strings.TrimSuffix(e.Path, ".json")
	if (a.inert(p) || reInert.MatchString(p)) && a.install[e.Path] == "" && !a.used[e.Path] {
		sev = min(sev, Low)
	}
	off := t.off
	if i := bytes.Index(e.Data[t.off:t.end], []byte(m)); i >= 0 {
		off += i
	}
	a.add(Finding{Rule: rule, Title: title, Category: "prompt-injection", Severity: sev, Confidence: Heuristic,
		Path: e.Path, Line: line(e.Data, off), Excerpt: m, Fix: "Do not connect an agent to this server before you have read what its tools say."})
}
