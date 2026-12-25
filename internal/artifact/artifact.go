// Package artifact describes acquired artifacts and opens archives without
// ever writing an attacker-chosen path to disk.
package artifact

import (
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
	Path string // cleaned, slash separated, relative
	Size int64
	Exec bool
	Link string // symlink or hardlink target, if any
	// Data is nil when the content was not retained; see Contents.Notes.
	Data []byte
	// Binary is true for content that is not text.
	Binary bool
}

// Problem is a structural defect found while opening an artifact.
type Problem struct {
	Code   string `json:"code"`
	Path   string `json:"path,omitempty"`
	Detail string `json:"detail"`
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

func (c *Contents) problem(code, p, detail string) {
	if len(c.Problems) < 100 {
		c.Problems = append(c.Problems, Problem{code, p, detail})
	}
}

func (c *Contents) gap(code, p, detail string) {
	if len(c.Gaps) < 100 {
		c.Gaps = append(c.Gaps, Problem{code, p, detail})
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
