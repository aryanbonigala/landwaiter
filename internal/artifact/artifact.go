// Package artifact describes acquired artifacts and opens archives without
// ever writing an attacker-chosen path to disk.
package artifact

import (
	"bytes"
	"path"
	"strings"
)

// Kind is the way an artifact was acquired. It selects which analyses apply.
type Kind string

const (
	NPM   Kind = "npm"
	PyPI  Kind = "pypi"
	Crate Kind = "crates.io"
	Git   Kind = "git"
	File  Kind = "file" // any other download: script, archive, binary
)

// Ref identifies one exact artifact.
type Ref struct {
	Kind    Kind   `json:"kind"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Source is the URL it came from, without query string or credentials.
	Source string `json:"source"`
	// Digest is "sha256:<hex>" for files and "git:<oid>" for git objects.
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	// Private is set for a registry that landwaiter found in the user's own
	// settings. Its package names are not sent to anyone.
	Private bool `json:"private,omitempty"`
}

// Label is a short human-readable identity.
func (r Ref) Label() string {
	if r.Name != "" && r.Version != "" {
		return string(r.Kind) + ":" + r.Name + "@" + r.Version
	}
	if r.Name != "" {
		return string(r.Kind) + ":" + r.Name
	}
	return r.Source
}

// Entry is one file inside an artifact.
type Entry struct {
	Path   string // cleaned, slash separated, relative
	Size   int64
	Exec   bool
	Link   string // symlink or hardlink target, if any
	Target string // path of the file that the link leads to, if it is in the archive
	Folder string // where the link leads to if that is no file in the archive
	// Data is nil when the content was not retained; see Contents.Notes.
	Data []byte
	// Binary is true for content that does not look like text. What it looks like
	// is up to its author: a shell runs a file that starts like a program or an
	// archive just as well. So small ones keep their data, for the case that
	// something runs them.
	Binary bool
	// Raw marks all text in a file that is run, whatever the file looks like.
	Raw bool
	// Nested is set for a file of an archive inside the artifact, which installers
	// leave closed.
	Nested bool

	// Plain is set for a file that was kept because it looks like text or has the name
	// of a script.
	Plain bool

	// NotText is set if the content is not text, also if the name says that it is.
	NotText bool

	// Aside is set for what is not one more file next to a script: all text of the
	// artifact itself, an archive inside it, a hard link, and what some tools take
	// for something else than a file.
	Aside bool

	// Partial is set if Data is only the start of a text.
	Partial bool
}

// Problem is a structural defect found while opening an artifact.
type Problem struct {
	Code   string `json:"code"`
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail"`
	Nested bool   `json:"nested,omitempty"` // as in Entry
}

// Contents is the opened artifact.
type Contents struct {
	Entries []Entry
	// Problems are hostile or malformed structure.
	Problems []Problem
	// Gaps are parts that could not be inspected. They reduce coverage.
	Gaps []Problem
	// Files and Inspected count regular files seen and files whose bytes were read.
	Files, Inspected int
	// Failed is set when the artifact itself could not be read to its end, so
	// another tool might see content that this analysis did not.
	Failed bool
	// Opaque is set when the whole artifact is a native program or a container
	// format that is not supported.
	Opaque bool
}

// AsText makes the analysis read the file as text, whatever it looks like.
func (e *Entry) AsText() { e.Binary = false }

// Text returns the content as a shell or an interpreter reads it, which may drop
// zero bytes.
func (e *Entry) Text() []byte {
	if bytes.IndexByte(e.Data, 0) < 0 {
		return e.Data
	}
	return bytes.ReplaceAll(e.Data, []byte{0}, nil)
}

// Texts returns every way to read the content: without zero bytes, and as it is if
// it has any. For some programs a zero byte separates two words.
func (e *Entry) Texts() [][]byte {
	if t := e.Text(); len(t) != len(e.Data) {
		return [][]byte{t, e.Data}
	}
	return [][]byte{e.Data}
}

// ShellRuns reports whether a shell would run the file if it was told to. bash and
// zsh refuse one with a zero byte in its first line.
func (e *Entry) ShellRuns() bool {
	line, _, _ := bytes.Cut(e.Data, []byte("\n"))
	return len(e.Data) > 0 && bytes.IndexByte(line, 0) < 0
}

// OnlyText is AsText for a file that is probably not a script. It leaves out what
// is not text.
func (e *Entry) OnlyText() {
	e.Data, _, _ = readable(bytes.NewReader(e.Data), int64(len(e.Data)))
	e.Binary = false
}

func (c *Contents) problem(code, p, detail string) {
	c.note(Problem{Code: code, Path: p, Detail: detail})
}

func (c *Contents) note(p Problem) { c.Problems = note(c.Problems, p) }

// note adds a problem. Many of one kind, or in a nested archive, must not hide another.
func note(l []Problem, p Problem) []Problem {
	n := 0
	for _, old := range l {
		if old.Code == p.Code && old.Nested == p.Nested {
			n++
		}
	}
	if n < 100 {
		l = append(l, p)
	}
	return l
}

func (c *Contents) gap(code, p, detail string) {
	if len(c.Gaps) < 100 {
		c.Gaps = append(c.Gaps, Problem{Code: code, Path: p, Detail: detail})
	}
}

// escapes reports whether an archive member path leaves its root.
func escapes(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') {
		return true
	}
	c := path.Clean(p)
	return c == ".." || strings.HasPrefix(c, "../")
}

func linkEscapes(from, target string) bool {
	target = strings.ReplaceAll(target, `\`, "/")
	if strings.HasPrefix(target, "/") {
		return true
	}
	return escapes(path.Join(path.Dir(from), target))
}

// linkWork is how many bytes of names may be compared to follow links. A real
// archive needs far less.
const linkWork = 1 << 30

// resolveLinks finds the files that links inside the archive lead to. A script may
// have its content in a file with another name. The links get no copy, because a
// few bytes make a link to a large file.
func (c *Contents) resolveLinks(work int) {
	files, links := map[string]*Entry{}, map[string]string{}
	for i := range c.Entries {
		if e := &c.Entries[i]; e.Link == "/"+e.Path {
			// tar writes this for a file that it is told to pack twice.
		} else if e.Link != "" {
			links[e.Path] = e.Link
		} else {
			files[e.Path] = e
		}
	}
	if len(links) == 0 {
		return
	}
	names := map[string]string{}
	folders := map[string]bool{} // whether the way there has a link
	for i := range c.Entries {
		e := &c.Entries[i]
		dir := path.Dir(e.Path)
		linked, known := folders[dir]
		if !known {
			linked = dir != "." && follow(dir, links, &work) != dir
			folders[dir] = linked
		}
		if linked {
			c.note(Problem{Code: "ambiguous-archive", Path: e.Path, Detail: "a file is stored through a link, so it ends up elsewhere", Nested: e.Nested})
		}
		if work < 0 {
			c.problem("resource-limit", e.Path, "the links in the archive take too long to follow")
			return
		}
		if e.Link == "" {
			continue
		}
		if files[e.Path] != nil {
			if e.Link != "/"+e.Path { // npm leaves out links, others let the last one win
				c.note(Problem{Code: "ambiguous-archive", Path: e.Path, Detail: "a file and a link have the same path", Nested: e.Nested})
			}
			continue
		}
		to := follow(e.Path, links, &work)
		t := files[to]
		if t == nil && to != "" {
			if names[to] == "" {
				names[to] = to
			}
			e.Folder = names[to] // many links can lead to one long name
		}
		if t == nil || t.Nested != e.Nested {
			continue
		}
		e.Target = t.Path
	}
	if work < 0 { // at the last one
		c.problem("resource-limit", "", "the links in the archive take too long to follow")
	}
}

// follow returns the path that p leads to, or "" if there is none. Any part of it
// can be a link. The target of a hard link starts with a slash and is counted
// from the root of the archive.
func follow(p string, links map[string]string, work *int) string {
	var at []byte
	rest := []string{p} // what is still to go, the next part at the end
	for hops := 0; len(rest) > 0; {
		part, more, found := strings.Cut(rest[len(rest)-1], "/")
		if rest = rest[:len(rest)-1]; found {
			rest = append(rest, more)
		}
		if *work -= len(part) + 16; *work < 0 {
			return ""
		}
		switch part {
		case "", ".":
			continue
		case "..":
			at = at[:max(bytes.LastIndexByte(at, '/'), 0)]
			continue
		}
		before := len(at)
		if before > 0 {
			at = append(at, '/')
		}
		at = append(at, part...)
		if *work -= len(at); *work < 0 {
			return ""
		}
		to, ok := links[string(at)]
		if !ok {
			continue
		}
		if hops++; hops > 40 { // as in the kernel
			return ""
		}
		if at = at[:before]; strings.HasPrefix(to, "/") {
			at = at[:0]
		}
		*work -= len(to)
		rest = append(rest, to)
	}
	return string(at)
}
