package analyze

import (
	"path"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// first is the plain reading of an artifact: only files that look like text, a file
// counts under its own name, and what runs is followed for a few steps. What it finds
// always stands. The closer look afterwards can only add to it, so that nothing can
// hide a file by giving that look something else to find.
func (a *analysis) first() {
	b := &analysis{ref: a.ref, c: a.c, inspected: a.inspected, simple: true, files: map[string]*artifact.Entry{}, install: map[string]string{}}
	var whole *artifact.Entry // an archive that also looks like any other file
	for i := range a.c.Entries {
		if e := &a.c.Entries[i]; e.Raw && e.Plain {
			whole = e
		}
	}
	var list []*artifact.Entry
	for i := range a.c.Entries {
		e := a.c.Entries[i]
		if len(e.Path) > maxPath || whole != nil && whole != &a.c.Entries[i] || whole == nil && e.Aside {
			continue
		}
		if !e.Plain {
			e.Data = nil
		}
		list = append(list, &e)
		b.files[e.Path] = &e
	}
	for _, e := range list {
		p := e.Path
		if e.Data == nil || strings.Contains(p, "!/") {
			continue
		}
		b.surface(p, e, len(list) == 1)
	}
	a.res.Findings = b.res.Findings
	a.base = b.install
	for p, why := range b.install {
		a.install[p] = why
	}
}

// surface notes what a file makes run. alone is set for the only file of a download.
func (a *analysis) surface(p string, e *artifact.Entry, alone bool) {
	dir, name := path.Split(p)
	switch {
	case name == "package.json":
		a.npm(p, dir, e)
	case name == "setup.py" && a.ref.Kind == artifact.PyPI && !strings.HasSuffix(a.ref.Source, ".whl"),
		name == "setup.py" && a.ref.Kind == artifact.Git && dir == "":
		a.runs(e.Path, "setup.py runs when the source distribution is built")
		a.pyImports(dir, e)
	case name == "build.rs" && a.ref.Kind == artifact.Crate:
		a.runs(e.Path, "build.rs runs when the crate is compiled")
	case strings.HasSuffix(name, ".pth") && a.ref.Kind == artifact.PyPI:
		a.pth(p, dir, e)
	case a.ref.Kind == artifact.File && alone:
		// A directly downloaded script is normally run next.
		a.runs(e.Path, "downloaded script")
	}
	if a.ref.Kind == artifact.Git || a.ref.Kind == artifact.File {
		if a.simple {
			a.projectConfig(p, e)
		} else {
			// After all that an installation runs, which is judged more strictly.
			a.last = append(a.last, func() { a.projectConfig(p, e) })
		}
	}
}

// followPlain marks the files that a command names, and what they import.
func (a *analysis) followPlain(dir, cmd, why string) {
	for _, tok := range reScriptPath.FindAllString(cmd, 64) {
		a.markPlain(path.Join(dir, tok), why, 0)
	}
}

func (a *analysis) markPlain(p, why string, imports int) {
	for _, cand := range []string{p, p + ".js", p + ".cjs", p + ".mjs", p + "/index.js", p + ".sh"} {
		e := a.files[cand]
		if e == nil || e.Data == nil || a.install[cand] != "" || base(cand) == "package.json" {
			continue
		}
		a.install[cand] = why
		if imports < maxImports {
			for _, m := range reLocalImport.FindAllSubmatch(e.Data, 200) {
				a.markPlain(path.Join(path.Dir(cand), string(m[1])), why, imports+1)
			}
		}
		return
	}
}
