package analyze

import (
	"bytes"
	"fmt"
	"maps"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// Result is everything the static analysis concluded.
type Result struct {
	Findings []Finding `json:"findings"`
	Coverage Coverage  `json:"coverage"`
	// RunsOnInstall is true when installing the artifact executes its code.
	RunsOnInstall bool `json:"runs_on_install"`
	// Incomplete is true when the time budget ran out or a detector crashed.
	Incomplete bool `json:"incomplete,omitempty"`
}

const detector = "landwaiter-static/" + Version

// context is when a file's code would run. It decides severity.
type context int

const (
	ctxInert   context = iota // docs, tests, examples
	ctxImport                 // runs when the user uses the software
	ctxInstall                // runs during installation or on opening the project
)

type analysis struct {
	ref     artifact.Ref
	c       *artifact.Contents
	res     Result
	files   map[string]*artifact.Entry
	install map[string]string // path -> why it runs automatically

	inspected   []string            // hosts that the user listed
	simple      bool                // see first
	base        map[string]string   // install, as first found it
	dist        map[string]int      // how many imports away from a command a file was found
	last        []func()            // to be read after everything else
	startedLast []func()            // and after that, the files that started scripts name
	lenient     bool                // do not report files that are too large
	partial     map[string]bool     // files reported by unread
	deep        map[string]bool     // files that an installation reaches after many imports
	started     map[string]bool     // files that only a script reaches that another one starts
	notText     map[string]bool     // those of them that do not look like text
	later       []string            // to be followed as such
	mains       map[string][]string // the main fields of each package.json that is imported

	// More files with a path that is in files. Some tools unpack one, some the other.
	others map[string][]*artifact.Entry

	// Files that links with another name lead to, and that are more than a document.
	used, agentDocs map[string]bool

	skills    []string          // folders with a SKILL.md, sorted, none inside of another
	skillFile map[string]string // files that links in those folders lead to, with the name of a link

	unlike map[string][]*artifact.Entry // files that do not look like text, by name
	node   bool                         // the name that is followed is given to something like Node.js
	from   int                          // how many imports away from the installation its files count
	work   int                          // spent on following what installation runs

	toolSaid map[ruleIn]bool // of what the description of a tool gave
}

// Run inspects an opened artifact. inspected are hosts that the user listed, whose
// downloads are inspected as well.
func Run(ref artifact.Ref, c *artifact.Contents, inspected ...string) Result {
	a := &analysis{ref: ref, c: c, inspected: inspected, dist: map[string]int{}, mains: map[string][]string{}, partial: map[string]bool{}, deep: map[string]bool{}, started: map[string]bool{}, notText: map[string]bool{}, others: map[string][]*artifact.Entry{}, used: map[string]bool{}, agentDocs: map[string]bool{}, skillFile: map[string]string{}, files: map[string]*artifact.Entry{}, install: map[string]string{}}
	long := ""
	for i := range c.Entries {
		e := &c.Entries[i]
		if len(e.Path) > maxPath {
			// No system unpacks it, and names of any length would make every step slow.
			// Its content is still scanned.
			long = "long-name: " + Clean(e.Path, 120) + ": the name is longer than any system allows"
			continue
		}
		old := a.files[e.Path]
		if old != nil && old.Link == "" && e.Link == "" {
			a.others[e.Path] = append(a.others[e.Path], old)
		}
		if e.Link == "" || old == nil || old.Link != "" { // npm leaves out links
			a.files[e.Path] = e
		}
	}
	a.first()
	a.findSkills()
	a.links()
	a.structure()
	closed := a.bytecode() // before surfaces, which can drop what is not text
	a.surfaces()
	for _, e := range closed {
		if !e.Exec || !e.Binary { // else it is counted as a program
			a.res.Coverage.closed(e.Path)
		}
	}
	a.scanAll()
	a.toolDescriptions()
	a.res.Findings = unrepeated(a.res.Findings)
	a.res.RunsOnInstall = len(a.install) > 0
	a.res.Coverage.Files, a.res.Coverage.Inspected = c.Files, c.Inspected
	for _, g := range c.Gaps {
		a.res.Coverage.Gaps = append(a.res.Coverage.Gaps, g.Code+": "+cleanPath(g.Path, 120)+": "+Clean(g.Detail, 200))
	}
	if long != "" {
		a.res.Incomplete = true
		a.res.Coverage.Gaps = append(a.res.Coverage.Gaps, long)
	}
	return a.res
}

// links makes the names of links stand for the files that they lead to. Such a
// file is analysed once, as the worst that one of its names makes of it.
func (a *analysis) links() {
	for i := range a.c.Entries {
		e := &a.c.Entries[i]
		f := a.files[e.Target]
		if e.Target == "" || f == nil || f.Link != "" || len(e.Path) > maxPath {
			continue
		}
		if a.files[e.Path].Link != "" {
			a.files[e.Path] = f
		}
		if (isScript(e.Path, f) || isScript(f.Path, f)) && a.ofSkill(e.Path) && a.contextOf(e.Path) != ctxInert && !rePython.MatchString(a.skillFile[f.Path]) {
			a.skillFile[f.Path] = e.Path
		}
		if reCode.MatchString(e.Path) && f.Data != nil {
			f.AsText()
		}
		if reAgentDoc.MatchString(e.Path) {
			a.agentDocs[f.Path] = true
		} else if code := reCode.MatchString(e.Path) || bytes.HasPrefix(f.Data, []byte("#!")); code && a.contextOf(e.Path) != ctxInert {
			a.used[f.Path] = true
		}
	}
}

// unrepeated drops findings that are there twice.
func unrepeated(l []Finding) (out []Finding) {
	type key struct {
		rule, path, excerpt string
		sev                 Severity
		line                int
	}
	seen := map[key]bool{}
	for _, f := range l {
		if k := (key{f.Rule, f.Path, f.Excerpt, f.Severity, f.Line}); !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

// scanAll analyses files in parallel. Results keep the artifact's file order so
// that the same bytes always give the same report.
func (a *analysis) scanAll() {
	deadline := time.Now().Add(budget)
	parts := make([]Result, len(a.c.Entries))
	var next atomic.Int64
	var late atomic.Bool
	var wg sync.WaitGroup
	for range min(4, runtime.NumCPU()) {
		wg.Go(func() {
			defer func() {
				// A crash on hostile input is an incomplete analysis, not a pass.
				if recover() != nil {
					late.Store(true)
				}
			}()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(parts) {
					return
				}
				if time.Now().After(deadline) {
					late.Store(true)
					return
				}
				one := a.part()
				one.file(&a.c.Entries[i])
				parts[i] = one.res
			}
		})
	}
	wg.Wait()
	a.res.Incomplete = a.res.Incomplete || late.Load()
	for _, p := range parts {
		a.res.Findings = append(a.res.Findings, p.Findings...)
		a.res.Coverage.Binaries += p.Coverage.Binaries
		names := p.Coverage.Compiled
		a.res.Coverage.Compiled = append(a.res.Coverage.Compiled, names[:min(len(names), maxCompiled-len(a.res.Coverage.Compiled))]...)
	}
}

func (a *analysis) add(f Finding) {
	f.Detector = detector
	if f.Basis == "" {
		f.Basis = "inferred"
	}
	f.Path = Clean(f.Path, 200)
	f.Excerpt = Clean(strings.TrimSpace(f.Excerpt), 200)
	a.res.Findings = append(a.res.Findings, f)
}

func (a *analysis) structure() {
	for _, p := range a.c.Problems {
		sev := Critical
		switch p.Code {
		case "duplicate-member", "special-file":
			sev = High
		case "link-escape":
			// Git stores links as data and checks them out as-is. Package
			// managers refuse or skip them. Neither writes through the link.
			sev = Medium
		}
		if p.Nested {
			// Installers and git leave nested archives closed.
			sev = Medium
		}
		a.add(Finding{Rule: "archive." + p.Code, Title: p.Detail, Category: "archive-safety",
			Severity: sev, Confidence: Structural, Basis: "observed", Path: p.Path})
	}
}

var (
	// The name of a link says that its file is code. README and .clinerules do not.
	reCode   = regexp.MustCompile(`(?i)\.(?:[cm]?[jt]sx?|pyw?|pth|(?:ba|z|fi)?sh|psm?1|bat|cmd|rb|pl|php|lua)$|(?:^|/)build\.rs$`)
	reInert  = regexp.MustCompile(`(?i)(?:^|/)(?:tests?|__tests__|spec|specs|e2e|fixtures?|testdata|examples?|docs?|benchmarks?|bench|samples?)/|(?:_test|\.test|\.spec)\.\w+$|(?:^|/)test_[^/]+\.py$`)
	reDocExt = regexp.MustCompile(`(?i)\.(?:md|mdx|rst|txt|html?|css|svg|csv|po|map|lock|ya?ml|xml|json|jsonl|d\.[mc]?ts)$`)
	// Files that agents load as instructions without being asked.
	reAgentDoc = regexp.MustCompile(`(?i)(?:^|/)(?:CLAUDE(?:\.local)?\.md|AGENTS(?:\.override)?\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md)$|(?:^|/)\.(?:cursor/rules|claude/(?:commands|agents|skills|rules)|codex/skills|agents/skills|windsurf/rules)/.+\.mdc?$`)
	reDoc      = regexp.MustCompile(`(?i)\.(?:md|mdx|rst|txt)$|(?:^|/)readme[^/]*$`)
)

func (a *analysis) contextOf(p string) context {
	if _, ok := a.install[p]; ok {
		return ctxInstall
	}
	if a.used[p] {
		return ctxImport
	}
	if a.inert(p) {
		return ctxInert
	}
	return ctxImport
}

// inert reports whether a file is only a document, a test or an example by its name.
func (a *analysis) inert(p string) bool {
	rel := p
	if a.ref.Kind == artifact.NPM || a.ref.Kind == artifact.PyPI || a.ref.Kind == artifact.Crate {
		// Drop the wrapper directory ("package/", "name-1.0/").
		if _, r, ok := strings.Cut(p, "/"); ok {
			rel = r
		}
	}
	return reDocExt.MatchString(rel) || reInert.MatchString(rel)
}

// aside reports whether a file only counts for critical findings: a test, a document,
// data or a file that is not text, which nothing but a started script names.
func (a *analysis) aside(p string) bool {
	return a.started[p] && !a.used[p] && (a.notText[p] || a.inert(p))
}

func (a *analysis) file(e *artifact.Entry) {
	if e.Binary {
		if e.Exec {
			a.res.Coverage.closed(e.Path)
		}
		return
	}
	if e.Data == nil {
		return
	}
	from := len(a.res.Findings)
	for i, t := range e.Texts() {
		one := a.part()
		as := *e
		as.Data = t
		one.text(&as)
		for _, f := range one.res.Findings {
			if i == 0 || !slices.ContainsFunc(a.res.Findings[from:], func(o Finding) bool { return o.Path == f.Path && o.Rule == f.Rule && o.Severity >= f.Severity }) {
				a.res.Findings = append(a.res.Findings, f)
			}
		}
	}
}

// part returns an analysis for one file, with findings of its own.
func (a *analysis) part() *analysis {
	return &analysis{ref: a.ref, c: a.c, simple: a.simple, base: a.base, files: a.files, install: a.install, deep: a.deep, started: a.started, notText: a.notText, used: a.used, agentDocs: a.agentDocs, skills: a.skills, skillFile: a.skillFile}
}

// text applies the rules to one way of reading a file.
func (a *analysis) text(e *artifact.Entry) {
	a.hiddenText(e)
	ctx := a.contextOf(e.Path)
	if a.agentDocs[e.Path] || reAgentDoc.MatchString(e.Path) {
		a.instructions(e, true)
	} else if reDoc.MatchString(e.Path) {
		a.instructions(e, false)
	}
	if ctx == ctxInert {
		return
	}
	caps, hits := scan(e.Data)
	// Not a test, also if an installation starts it.
	if (a.used[e.Path] || !a.inert(e.Path)) && (a.skillFile[e.Path] != "" || isScript(e.Path, e) && a.ofSkill(e.Path)) {
		a.skillRules(e, caps)
	}
	for _, r := range rules {
		deep := a.deep[e.Path]
		// What only the closer look found to run is judged as before as well.
		_, before := a.base[e.Path]
		imported := (ctx == ctxImport || deep || !a.simple && !before && !a.inert(e.Path)) && r.when&onImport != 0
		if r.when != 0 && !(ctx == ctxInstall && r.when&onInstall != 0 || imported) {
			continue
		}
		if !caps.has(r.all) || (r.any != 0 && !caps.any(r.any)) {
			continue
		}
		loc, at, sev := hits[lowest(r.all|r.any&caps)], hits, r.sev
		if r.id == "beacon.install" && a.ref.Kind == artifact.File {
			sev = Low // installers look at the machine they are installing on
		}
		if r.id == "exec.fetched-import" && a.ref.Kind == artifact.NPM && devLoaders.MatchString(a.ref.Source) && reDevEval.Match(e.Data) {
			sev = Medium
		}
		if r.correlated && sev == Critical {
			if near := close(r, caps, hits); near != nil {
				at = near // the report names the lines that decided
			} else {
				// Unrelated parts of a large bundle are weaker evidence.
				sev = High
			}
		}
		if r.id == "exfil.install" && sev == Critical && a.ref.Kind == artifact.File && !deep && reShell.Match(e.Data) && !caps.any(capUsesKey|secrets&^capCredFile) {
			// So is an installer that only checks who owns the folder of GnuPG.
			if rest, _ := scan(withoutGnuPGCheck(e.Data)); !rest.any(capCredFile) {
				sev = High
			}
		}
		if (deep && r.when != 0 && !imported || a.aside(e.Path)) && sev < Critical {
			continue
		}
		conf := Heuristic
		if r.correlated {
			conf = Correlated
		}
		a.add(Finding{Rule: r.id, Title: r.title, Category: r.category, Severity: sev, Confidence: conf,
			Path: e.Path, Line: line(e.Data, loc.off), Excerpt: excerpt(e.Data, loc), Also: places(e.Data, loc, (r.all|r.any)&caps, at), Fix: r.fix})
	}
}

// devLoaders are packages that bring the loader React Native uses during
// development, which runs what the developer's own machine sends. Expo and
// Reanimated need them. The address is where the package was downloaded, so
// that no other package can claim to be one.
var devLoaders = regexp.MustCompile(`^https://registry\.(?:npmjs\.org|yarnpkg\.com)/(?:@expo/log-box|expo-sqlite|react-native-worklets)/-/`)

var reShell = regexp.MustCompile(`^#![^\n]*\b(?:ba|da|z)?sh\b`)

// reGnuPGCheck matches whole lines that name the folder of GnuPG and cannot read
// what is in it: a comment, the question whether it exists, and a listing that is
// thrown away, with a message if it fails. Any other line counts as reading it.
var reGnuPGCheck = regexp.MustCompile("^[ \\t]*(?:#[^\\n]*|if \\[ -d ~/\\.gnupg \\]; then|" +
	"ls -l ~/\\.gnupg > /dev/null 2>&1(?: \\|\\| \\(log \"(?:[^\"`$\\\\\\n]|\\$\\(whoami\\))*\" && clean_exit \\d+\\))?)[ \\t]*$")

// withoutGnuPGCheck returns a script without the lines that reGnuPGCheck matches.
func withoutGnuPGCheck(b []byte) []byte {
	if bytes.Contains(b, []byte("$_")) || bytes.Contains(b, []byte("${_")) {
		return b // the shell keeps the last word of a command there
	}
	var out []byte
	joined := false // a backslash at the end makes the next line part of this one
	for l := range bytes.Lines(b) {
		if joined || !bytes.Contains(l, []byte("~/.gnupg")) || !reGnuPGCheck.Match(bytes.TrimSuffix(l, []byte("\n"))) {
			out = append(out, l...)
		}
		joined = bytes.HasSuffix(bytes.TrimRight(l, "\r\n"), []byte(`\`))
	}
	return out
}

var reDevEval = regexp.MustCompile(`\bglobalEvalWithSourceUrl\(\w+,\s*\w+\)|\bglobalThis\.evalWithSourceUrl\(\w+,\s*\w+\)|\breturn eval\(body\);\s*throw new Error\(.Failed to load split bundle from URL:`)

// close returns the places if the capabilities a rule combines occur near each other.
func close(r rule, caps capability, hits map[capability]hit) map[capability]hit {
	if other, two := hits[capNetworkToo]; two && r.all.has(capNetwork) {
		second := maps.Clone(hits)
		second[capNetwork] = other
		delete(second, capNetworkToo)
		if near := close(r, caps, second); near != nil {
			return near
		}
	}
	const near = 16 << 10
	lo, hi := -1, 0
	need := r.all | lowest(r.any&caps)
	for c, h := range hits {
		if need&c == 0 {
			continue
		}
		if lo < 0 || h.off < lo {
			lo = h.off
		}
		hi = max(hi, h.off)
	}
	if hi-lo > near {
		return nil
	}
	return hits
}

func lowest(c capability) capability { return c & -c }

// budget bounds the time one artifact may take. Running out is a failed check.
const budget = 120 * time.Second

// line returns the number of the line at off. Some patterns begin with the end
// of the line before; what they found is on the next one.
func line(b []byte, off int) int {
	for off < len(b) && b[off] == '\n' {
		off++
	}
	return bytes.Count(b[:off], []byte("\n")) + 1
}

func excerpt(b []byte, h hit) string {
	end := min(h.end, h.off+200)
	s := b[h.off:end]
	if i := bytes.IndexByte(bytes.TrimLeft(s, "\n"), '\n'); i > 0 {
		s = bytes.TrimLeft(s, "\n")[:i]
	}
	return string(s)
}

// places returns the lines of the other parts of a combined finding. The first place
// is often the ordinary half, such as the download, and explains little alone.
func places(b []byte, first hit, need capability, hits map[capability]hit) []int {
	at := []hit{first}
	for c, h := range hits {
		if need&c != 0 {
			at = append(at, h)
		}
	}
	return linesOf(b, at)
}

// linesOf returns the lines of at that differ from that of the first. Their text is
// left out of the report: it can hold a login that the finding has nothing to do with.
func linesOf(b []byte, at []hit) (all []int) {
	first := line(b, at[0].off)
	for _, h := range at[1:] {
		if n := line(b, h.off); n != first {
			all = append(all, n)
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}

// maxBlank different invisible characters in a row have no use in a program.
// A few zero-width spaces do not count: React pads labels with up to nine.
const maxBlank = 8

// hiddenText finds characters that make a file read differently to a person
// than to a machine.
func (a *analysis) hiddenText(e *artifact.Entry) {
	doc := reDoc.MatchString(e.Path)
	if (a.contextOf(e.Path) == ctxInert || a.aside(e.Path)) && !doc {
		if !a.agentDocs[e.Path] {
			return
		}
		doc = true
	}
	var tags, bidi, first, firstBidi, blank, blankRun, blankAt, firstBlank int
	var blankFirst, tag rune
	tagEnd, ordered, same := 0, 0, 0
	mixed := false
	for i, r := range string(e.Data) {
		// Variation selectors and zero-width characters. Text uses one at a time.
		if r >= 0xE0100 && r <= 0xE01EF || r >= 0xFE00 && r <= 0xFE0E || r >= 0x200B && r <= 0x200D || r == 0x2060 {
			if blankRun++; blankRun == 1 {
				blankAt, blankFirst, mixed = i, r, false
			}
			if mixed = mixed || r != blankFirst; (mixed || r != 0x200B || blankRun > 2*maxBlank) && blankRun > blank {
				blank, firstBlank = blankRun, blankAt
			}
		} else {
			blankRun = 0
		}
		switch {
		case r >= 0xE0020 && r <= 0xE007F:
			// The same one three times or more, with other text between them, says no more
			// than one, and the alphabet in its order says little. Test data is like that:
			// the domain names of Unicode in the idna crate, and the Big List of Naughty
			// Strings. Words have double letters and a few in order, as in "first", so
			// those count.
			if tags == 0 {
				first = i
			}
			if next := i == tagEnd; next && r == tag+1 {
				ordered, same = ordered+1, 0
			} else if !next && r == tag {
				ordered, same = 0, same+1
			} else {
				ordered, same = 0, 0
			}
			if same == 2 {
				tags-- // so the second did not count either
			} else if ordered < 9 && same < 2 {
				tags++
			}
			tag, tagEnd = r, i+utf8.RuneLen(r)
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			if bidi++; bidi == 1 {
				firstBidi = i
			}
		}
	}
	// Flag emoji for subdivisions use at most six tag characters each.
	if tags > 24 {
		a.add(Finding{Rule: "hidden.unicode-tags", Title: "file contains invisible Unicode tag characters, a known way to hide instructions from people",
			Category: "prompt-injection", Severity: Critical, Confidence: Structural, Basis: "observed",
			Path: e.Path, Line: line(e.Data, first), Excerpt: fmt.Sprintf("%d invisible characters", tags)})
	}
	if blank >= maxBlank && !doc {
		a.add(Finding{Rule: "hidden.invisible-code", Title: "source code contains a run of invisible characters, which can hold a hidden program",
			Category: "obfuscation", Severity: High, Confidence: Structural, Basis: "observed",
			Path: e.Path, Line: line(e.Data, firstBlank), Excerpt: fmt.Sprintf("%d invisible characters", blank)})
	}
	if bidi > 0 && !doc {
		a.add(Finding{Rule: "hidden.bidi", Title: "source code contains bidirectional control characters that can disguise its meaning",
			Category: "obfuscation", Severity: Medium, Confidence: Structural, Basis: "observed",
			Path: e.Path, Line: line(e.Data, firstBidi)})
	}
}

func base(p string) string { return path.Base(p) }
