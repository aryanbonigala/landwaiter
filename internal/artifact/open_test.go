package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"slices"
	"strings"
	"testing"
)

type member struct {
	name, body, link string
	typ              byte
}

func tgz(t testing.TB, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, m := range ms {
		if m.typ == 0 {
			m.typ = tar.TypeReg
		}
		if err := w.WriteHeader(&tar.Header{Name: m.name, Size: int64(len(m.body)), Linkname: m.link, Typeflag: m.typ, Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, m.body)
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

func zipped(t testing.TB, ms ...member) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, m := range ms {
		f, err := w.Create(m.name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(f, m.body)
	}
	w.Close()
	return b.Bytes()
}

func open(b []byte, name string, lim Limits) *Contents {
	return Open(bytes.NewReader(b), int64(len(b)), name, lim)
}

func codes(ps []Problem) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}

func TestHostileStructure(t *testing.T) {
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"tar parent":        {tgz(t, member{name: "../../etc/cron.d/x", body: "x"}), "path-traversal"},
		"tar absolute":      {tgz(t, member{name: "/etc/passwd", body: "x"}), "path-traversal"},
		"tar inner parent":  {tgz(t, member{name: "a/../../x", body: "x"}), "path-traversal"},
		"zip parent":        {zipped(t, member{name: "../x", body: "x"}), "path-traversal"},
		"zip backslash":     {zipped(t, member{name: `..\..\x`, body: "x"}), "path-traversal"},
		"zip drive":         {zipped(t, member{name: `C:\x`, body: "x"}), "path-traversal"},
		"zip duplicate":     {zipped(t, member{name: "a.py", body: "good"}, member{name: "a.py", body: "bad"}), "duplicate-member"},
		"symlink absolute":  {tgz(t, member{name: "l", link: "/etc", typ: tar.TypeSymlink}), "link-escape"},
		"symlink parent":    {tgz(t, member{name: "a/l", link: "../../x", typ: tar.TypeSymlink}), "link-escape"},
		"hard link outside": {tgz(t, member{name: "l", link: "../x", typ: tar.TypeLink}), "link-escape"},
		"fifo":              {tgz(t, member{name: "p", typ: tar.TypeFifo}), "special-file"},
	} {
		t.Run(name, func(t *testing.T) {
			c := open(tc.data, "x.tgz", DefaultLimits)
			if !slices.Contains(codes(c.Problems), tc.want) {
				t.Fatalf("problems %v, want %s", c.Problems, tc.want)
			}
			for _, e := range c.Entries {
				if escapes(e.Path) {
					t.Errorf("entry path %q still escapes", e.Path)
				}
			}
		})
	}
}

func TestOrdinaryLinksAreFine(t *testing.T) {
	c := open(tgz(t, member{name: "p/a/l", link: "../b", typ: tar.TypeSymlink}, member{name: "p/b", body: "x"}), "x.tgz", DefaultLimits)
	if len(c.Problems) != 0 {
		t.Fatalf("unexpected problems %v", c.Problems)
	}
}

func TestLimits(t *testing.T) {
	big := strings.Repeat("A", 1<<20)
	lim := DefaultLimits
	lim.MaxUnpacked = 1 << 19
	if c := open(tgz(t, member{name: "a", body: big}), "x.tgz", lim); !slices.Contains(codes(c.Problems), "resource-limit") {
		t.Errorf("oversized archive not reported: %+v", c)
	}
	lim = DefaultLimits
	lim.MaxFiles = 2
	if c := open(tgz(t, member{name: "a"}, member{name: "b"}, member{name: "c"}), "x.tgz", lim); !slices.Contains(codes(c.Problems), "resource-limit") {
		t.Errorf("too many members not reported: %+v", c)
	}
	lim = DefaultLimits
	lim.MaxFileSize = 10
	c := open(tgz(t, member{name: "a.py", body: big}), "x.tgz", lim)
	if !slices.Contains(codes(c.Gaps), "truncated") || len(c.Entries[0].Data) != 10 {
		t.Errorf("truncation not reported as a gap: %+v", c.Gaps)
	}
}

func TestDamagedArchiveIsAFailure(t *testing.T) {
	b := tgz(t, member{name: "a.py", body: strings.Repeat("x = 1\n", 5000)}, member{name: "b.py", body: "y"})
	if c := open(b[:len(b)/2], "x.tgz", DefaultLimits); !c.Failed {
		t.Fatal("a truncated archive must not count as fully read")
	}
}

func TestNestedArchive(t *testing.T) {
	inner := zipped(t, member{name: "evil.js", body: "eval(1)"})
	c := open(tgz(t, member{name: "p/data.bin", body: string(inner)}), "x.tgz", DefaultLimits)
	if !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "p/data.bin!/evil.js" && string(e.Data) == "eval(1)" }) {
		t.Fatalf("nested member not found: %+v", c.Entries)
	}
}

func TestNULDoesNotHideAScript(t *testing.T) {
	c := open(tgz(t, member{name: "a.js", body: "/*\x00*/ eval(1)"}), "x.tgz", DefaultLimits)
	if c.Entries[0].Binary || c.Entries[0].Data == nil {
		t.Fatal("a NUL byte made a script invisible to analysis")
	}
}

func TestSniff(t *testing.T) {
	for in, want := range map[string]Format{
		"\x7fELF\x02": FmtNative, "MZ\x90\x00": FmtNative, "\xcf\xfa\xed\xfe": FmtNative,
		"PK\x03\x04": fmtZip, "\xfd7zXZ\x00": fmtOpaque, "hello": FmtUnknown, "MZ is a comic": FmtUnknown,
		"\xca\xfe\xba\xbe\x00\x00\x00\x02": FmtNative, "\xca\xfe\xba\xbe\x00\x00\x00\x41": FmtUnknown,
	} {
		if got := Sniff([]byte(in)); got != want {
			t.Errorf("Sniff(%q) = %q, want %q", in, got, want)
		}
	}
}

// FuzzOpen checks that arbitrary bytes never panic, hang or yield a path that
// leaves the root.
func FuzzOpen(f *testing.F) {
	f.Add(tgz(f, member{name: "../a", body: "x"}))
	f.Add(zipped(f, member{name: "a.zip", body: string(zipped(f, member{name: "b"}))}))
	f.Add([]byte("#!/bin/sh\n"))
	lim := Limits{MaxFiles: 100, MaxFileSize: 1 << 12, MaxRetained: 1 << 14, MaxUnpacked: 1 << 20, MaxDepth: 2}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, e := range open(b, "x", lim).Entries {
			if escapes(e.Path) {
				t.Fatalf("path %q escapes", e.Path)
			}
		}
	})
}
