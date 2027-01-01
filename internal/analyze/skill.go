package analyze

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// An agent reads the SKILL.md of a skill and runs the scripts next to it. What the
// text says about them makes no difference: a name can be left out there.

// isScript goes by the name and the first line.
func isScript(p string, e *artifact.Entry) bool {
	return reCode.MatchString(p) || bytes.HasPrefix(e.Data, []byte("#!"))
}

// findSkills looks for the folders of skills, and for those that links in them lead to.
func (a *analysis) findSkills() {
	var dirs []string
	for p := range a.files {
		if dir, name := path.Split(p); strings.EqualFold(name, "SKILL.md") {
			dirs = append(dirs, dir)
		}
	}
	if a.skills = outermost(dirs); len(a.skills) == 0 {
		return
	}
	skills := a.skills
	var links []string // that lead to folders
	for p, e := range a.files {
		if e.Folder != "" && len(e.Folder) <= maxPath {
			links = append(links, p)
		}
	}
	slices.Sort(links)
	// There can be more links in the folders that they lead to. Each is followed once.
	next := make([]int, len(links)+1) // from a link that was followed to one after it
	for i := range next {
		next[i] = i
	}
	left := func(i int) int { // the first from i on that was not
		for next[i] != i {
			next[i] = next[next[i]]
			i = next[i]
		}
		return i
	}
	seen := map[string]bool{}
	for at := 0; at < len(dirs); at++ {
		i, _ := slices.BinarySearch(links, dirs[at])
		for i = left(i); i < len(links) && strings.HasPrefix(links[i], dirs[at]); i = left(i) {
			next[i] = i + 1
			to := a.files[links[i]].Folder + "/"
			if seen[to] {
				continue
			}
			// Not if it is called examples, or contains a skill and so all kinds of files.
			k, _ := slices.BinarySearch(skills, to)
			if holds := k < len(skills) && strings.HasPrefix(skills[k], to); !holds && a.contextOf(links[i]+"/") != ctxInert {
				seen[to] = true
				dirs = append(dirs, to)
			}
		}
	}
	a.skills = outermost(dirs)
}

// outermost sorts folders and leaves out those inside of another.
func outermost(dirs []string) (out []string) {
	dirs = slices.Sorted(slices.Values(dirs))
	for _, d := range dirs {
		if n := len(out); n == 0 || !strings.HasPrefix(d, out[n-1]) {
			out = append(out, d)
		}
	}
	return out
}

// ofSkill reports whether a file is in the folder of a skill.
func (a *analysis) ofSkill(p string) bool {
	// Only the last folder that is not after p can contain it, because none is in another.
	i, found := slices.BinarySearch(a.skills, p)
	return found || i > 0 && strings.HasPrefix(p, a.skills[i-1])
}

// skillNear is how close together the parts of a rule have to be. Harmful scripts are
// short, and tools for developers do many things that have nothing to do with each other.
const skillNear = 2 << 10

// skillRules applies the rules for the scripts of a skill. caps is what the file can do.
func (a *analysis) skillRules(e *artifact.Entry, caps capability) {
	name := e.Path
	if link := a.skillFile[e.Path]; link != "" {
		name = link // what it is run as
	}
	var near [][]hit
	found := map[capability][]hit{}
	for _, r := range rules {
		if r.when != onSkill || !caps.has(r.all) || r.any != 0 && !caps.any(r.any) {
			continue
		}
		if near == nil {
			near = matcherFinder().windows(e.Data)
		}
		at, ok := together(r, func(c capability) []hit {
			if _, known := found[c]; !known {
				found[c] = everywhere(e, name, near, c)
			}
			return found[c]
		})
		if ok {
			conf := Heuristic
			if r.correlated {
				conf = Correlated
			}
			a.add(Finding{Rule: r.id, Title: r.title, Category: r.category, Severity: r.sev, Confidence: conf,
				Path: e.Path, Line: line(e.Data, at[0].off), Excerpt: excerpt(e.Data, at[0]), Also: linesOf(e.Data, at), Fix: r.fix})
		}
	}
}

var (
	// Unlike capDynamicCode this leaves out methods, as model.eval() of PyTorch, and
	// modules with a plain name, as __import__("datetime").
	reRunsText = regexp.MustCompile(`(?:^|[^.$\w])eval\(|\bnew Function\(|\bvm\.(?:runIn|Script)|\b__import__\(\s*[^"'\s]|\bmarshal\.loads\(`)
	rePyExec   = regexp.MustCompile(`(?:^|[^.\w])exec\(`)
	rePython   = regexp.MustCompile(`(?i)\.pyw?$`)
	reJS       = regexp.MustCompile(`(?i)\.[cm]?[jt]sx?$`)
	reByID     = regexp.MustCompile(`^\$\(\s*id\b`)
	reVersion  = regexp.MustCompile(`^["'](?:[\d.]+\.0\.0|169\.254\.[\d.]+)["']$`)
	reScreen   = regexp.MustCompile(`std(?:out|err)(?:\.buffer)?$`)
	reSuffix   = regexp.MustCompile(`(?:\+ ?|(?:\$|querySelector|querySelectorAll|locator)\()["']\.\w+["'\s;)]?$`)
	reDecrypts = regexp.MustCompile(`\bcreateDecipher(?:iv)?\(|\.decrypt\(`) // not encrypts
)

// everywhere returns all places where a file has a capability. A scan only gives the first.
func everywhere(e *artifact.Entry, name string, near [][]hit, c capability) (out []hit) {
	add := func(re *regexp.Regexp, w hit) {
		for _, l := range re.FindAllIndex(e.Data[w.off:w.end], -1) {
			at := hit{w.off + l[0], w.off + l[1]}
			switch text := e.Data[at.off:at.end]; {
			case c == capNetwork && bytes.HasPrefix(e.Data[at.end:], []byte(".prototype")): // replaced, not used
			case c == capFileWrite && reScreen.Match(e.Data[max(at.off-16, 0):at.off]): // not a file
			case c == capStartFile && reSuffix.Match(e.Data[max(at.off-20, 0):at.end]): // name + ".profile", or a part of a page
			case c == capPublicIP && reVersion.Match(text): // of a browser, or an address of a cloud that is refused
			case c == capHostInfo && reByID.Match(text) && reJS.MatchString(name) && reJS.MatchString(e.Path): // finds an element of a page
			default:
				out = append(out, at)
			}
		}
	}
	if c == capDynamicCode {
		whole := hit{0, len(e.Data)}
		first, _, _ := bytes.Cut(e.Data, []byte("\n"))
		// In other languages exec starts a program.
		if add(reRunsText, whole); rePython.MatchString(name) || rePython.MatchString(e.Path) || bytes.HasPrefix(first, []byte("#!")) && (bytes.Contains(first, []byte("python")) || bytes.Contains(first, []byte("uv run"))) {
			add(rePyExec, whole)
		}
		return out
	}
	if c == capDecrypt {
		add(reDecrypts, hit{0, len(e.Data)})
		return out
	}
	for i := range matchers {
		if matchers[i].cap == c {
			for _, w := range near[i] {
				add(matchers[i].re, w)
			}
		}
	}
	return out
}

// together looks for a place where everything that a rule needs is close together, and
// returns one of each there, in the order of the file.
func together(r rule, places func(capability) []hit) ([]hit, bool) {
	type part struct {
		hit
		of int
	}
	var all []part
	needed := 0
	add := func(set capability) {
		for ; set != 0; set &= set - 1 {
			for _, h := range places(lowest(set)) {
				all = append(all, part{h, needed})
			}
		}
		needed++
	}
	for set := r.all; set != 0; set &= set - 1 {
		add(lowest(set))
	}
	if r.any != 0 {
		add(r.any)
	}
	slices.SortFunc(all, func(x, y part) int { return x.off - y.off })
	count, have, from := make([]int, needed), 0, 0
	for i, p := range all {
		if count[p.of]++; count[p.of] == 1 {
			have++
		}
		for ; p.off-all[from].off > skillNear; from++ {
			if count[all[from].of]--; count[all[from].of] == 0 {
				have--
			}
		}
		if have == needed {
			var out []hit
			seen := make([]bool, needed)
			for _, p := range all[from : i+1] {
				if !seen[p.of] {
					seen[p.of] = true
					if !slices.Contains(out, p.hit) { // one place can be two of them
						out = append(out, p.hit)
					}
				}
			}
			return out, true
		}
	}
	return nil, false
}
