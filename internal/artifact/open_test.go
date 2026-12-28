package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math/rand"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

// at returns the file under a path, which can be a link.
func (c *Contents) at(p string) *Entry {
	for i := range c.Entries {
		if e := &c.Entries[i]; e.Path == p && e.Target != "" {
			return c.at(e.Target)
		} else if e.Path == p {
			return e
		}
	}
	return &Entry{}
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

// Package managers must not find other files in an archive than the ones that
// were inspected.
func TestArchiveThatReadsInTwoWays(t *testing.T) {
	gz := func(b []byte) []byte {
		var o bytes.Buffer
		w := gzip.NewWriter(&o)
		w.Write(b)
		w.Close()
		return o.Bytes()
	}
	plain := func(ms ...member) []byte {
		r, err := gzip.NewReader(bytes.NewReader(tgz(t, ms...)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		return b
	}
	good, bad := member{name: "x/a.py", body: "good"}, member{name: "x/b.py", body: "bad"}
	z, tr := zipped(t, good), plain(good)
	cat := func(bs ...[]byte) []byte { return bytes.Join(bs, nil) }
	// The central directory of a names what the local headers of b do not.
	renamed := bytes.Replace(zipped(t, good), []byte("x/a.py"), []byte("x/c.py"), 1)
	comment := bytes.Clone(z)
	comment[len(comment)-2] = 22
	// block is a tar header with a valid checksum.
	block := func(name string, typ byte, size int) []byte {
		b := make([]byte, 512)
		copy(b, name)
		copy(b[100:], "0000644\x00")
		copy(b[124:], fmt.Sprintf("%011o\x00", size))
		copy(b[148:], "        ")
		b[156] = typ
		copy(b[257:], "ustar\x0000")
		sum := 0
		for _, c := range b {
			sum += int(c)
		}
		copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
		return b
	}
	pad := func(s string) []byte { return append([]byte(s), make([]byte, 512-len(s))...) }
	pax := func(size int, between ...[]byte) []byte {
		rec := fmt.Sprintf("10 size=%d\n", size)
		return cat(block("pax", 'x', len(rec)), pad(rec), cat(between...), block("x/a.py", '0', 4), pad("good"), make([]byte, 1024))
	}
	// Old versions of npm wrote large user numbers in binary. Go's reader then
	// calls the format unknown, as it does for a mix of PAX and GNU headers.
	odd := pax(4)
	owner := odd[1024:1536]
	copy(owner[108:], "\x80\x00\x00\x00\x00X#@")
	summed := func(h []byte) {
		copy(h[148:], "        ")
		sum := 0
		for _, c := range h {
			sum += int(c)
		}
		copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
	}
	summed(owner)
	// npm refuses such a header and reads the file as headers.
	hides := cat(block("x/a.py", '0', 4), pad("good"), make([]byte, 1024))
	copy(hides[108:], "\xb6000000\x00")
	copy(hides[257:], "USTAR")
	summed(hides[:512])
	for name, c := range map[string]struct {
		data  []byte
		wrong bool
	}{
		"zip after tar":                      {cat(tr, z), true},
		"zip after compressed tar":           {cat(gz(tr), z), true},
		"tar after tar":                      {cat(tr, plain(bad)), true},
		"second gzip member":                 {cat(gz(tr), gz(plain(bad))), true},
		"stacked zips":                       {cat(z, zipped(t, bad)), true},
		"bytes before the directory":         {bytes.Replace(z, []byte("PK\x01\x02"), []byte("hiddenPK\x01\x02"), 1), true},
		"other local name":                   {renamed, true},
		"directory in the comment":           {cat(comment, z[len(z)-22:]), true},
		"another PAX size":                   {pax(3), true},
		"PAX size before a GNU header":       {pax(4, block("././@LongLink", 'L', 7), pad("x/a.py\x00")), true},
		"the same PAX size and an odd owner": {odd, false},
		"an odd owner in an odd format":      {hides, true},
		"the same PAX size":                  {pax(4), false},
		"tar":                                {tr, false},
		"tar with more padding":              {cat(tr, make([]byte, 10240)), false},
		"tar in two gzip members":            {cat(gz(tr[:700]), gz(tr[700:])), false},
		"zip":                                {z, false},
		"zip with a folder":                  {zipped(t, member{name: "x/"}, good, bad), false},
		"empty zip":                          {zipped(t), false},
	} {
		got := open(c.data, "x", DefaultLimits)
		if wrong := got.Failed || slices.Contains(codes(got.Problems), "ambiguous-archive"); wrong != c.wrong {
			t.Errorf("%s: stopped %v, want %v (%v %v)", name, wrong, c.wrong, got.Problems, got.Gaps)
		}
	}
}

// Each of these is read by npm or pip in another way than by a careless
// inspection. The names of the cases say what is odd about them.
func TestMemberThatReadsInTwoWays(t *testing.T) {
	type field struct {
		at int
		s  string
	}
	head := func(name string, typ byte, size int, more ...field) []byte {
		b := make([]byte, 512)
		copy(b, name)
		copy(b[100:], "0000644\x00")
		copy(b[124:], fmt.Sprintf("%011o\x00", size))
		copy(b[148:], "        ")
		b[156] = typ
		copy(b[257:], "ustar\x0000")
		for _, f := range more {
			copy(b[f.at:], f.s)
		}
		sum := 0
		for _, c := range b {
			sum += int(c)
		}
		copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
		return b
	}
	edit := func(b []byte, at int, s func([]byte) string) []byte { copy(b[at:], s(b)); return b }
	pad := func(s string) []byte { return append([]byte(s), make([]byte, (512-len(s)%512)%512)...) }
	rec := func(kv string) string {
		n := len(kv) + 3
		for len(fmt.Sprint(n))+len(kv)+2 != n {
			n++
		}
		return fmt.Sprintf("%d %s\n", n, kv)
	}
	ext := func(typ byte, recs string) []byte {
		return append(head("pax", typ, len(recs)), pad(recs)...)
	}
	file := append(head("x/a.py", '0', 4), pad("good")...)
	end := make([]byte, 1024)
	join := func(bs ...[]byte) []byte { return append(bytes.Join(bs, nil), end...) }

	var made []byte
	makeZip := func(name string, change func(*zip.FileHeader), edit func([]byte)) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		h := &zip.FileHeader{Name: name, Method: zip.Store, CRC32: 0x12345678, CompressedSize64: 4, UncompressedSize64: 4}
		change(h)
		f, err := w.CreateRaw(h)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(f, "evil")
		w.Close()
		made = b.Bytes()
		edit(made)
		return made
	}
	none, as := func(*zip.FileHeader) {}, func([]byte) {}
	apk := func(magic, padding string) []byte {
		z := zipped(t, member{name: "a", body: "x"})
		i := bytes.Index(z, []byte("PK\x01\x02"))
		size := []byte{34, 0, 0, 0, 0, 0, 0, 0}
		if padding != "" {
			padding = strings.Repeat(padding, 4096-i)
		}
		block := bytes.Join([][]byte{[]byte(padding), size, []byte("0123456789"), size, []byte(magic)}, nil)
		out := bytes.Join([][]byte{z[:i], block, z[i:]}, nil)
		e := len(out) - 22
		binary.LittleEndian.PutUint32(out[e+16:], uint32(i+len(block))) // where the directory starts
		return out
	}
	// A second directory inside a member, reached through a zip64 end record that
	// only some readers look at.
	z64 := func(change func(rec []byte)) []byte {
		z := zipped(t, member{name: "a.py", body: "good"})
		i, e := bytes.Index(z, []byte("PK\x01\x02")), len(z)-22
		rec := make([]byte, 56+20)
		le := binary.LittleEndian
		copy(rec, "PK\x06\x06")
		le.PutUint64(rec[4:], 44)
		le.PutUint64(rec[24:], 1)
		le.PutUint64(rec[32:], 1)
		le.PutUint64(rec[40:], uint64(e-i))
		le.PutUint64(rec[48:], uint64(i))
		copy(rec[56:], "PK\x06\x07")
		le.PutUint64(rec[64:], uint64(e))
		le.PutUint32(rec[72:], 1)
		change(rec)
		return bytes.Join([][]byte{z[:e], rec, z[e:]}, nil)
	}
	for name, c := range map[string]struct {
		data  []byte
		wrong bool
	}{
		"zip64: the same":            {z64(func([]byte) {}), false},
		"zip64: other place":         {z64(func(b []byte) { b[48]-- }), true},
		"zip64: other size":          {z64(func(b []byte) { b[40]++ }), true},
		"zip64: other count":         {z64(func(b []byte) { b[32]++ }), true},
		"zip: other size at the end": {makeZip("a.py", none, func(b []byte) { b[len(b)-10]++ }), true},
		"prefix that only some read": {join(head("a.py", '0', 4, field{257, "\x00\x00\x00\x00\x00\x00\x00\x00"}, field{345, "x"}), pad("good")), true},
		"prefix":                     {join(head("a.py", '0', 4, field{345, "x"}), pad("good")), false},
		"signed checksum": {join(edit(head("x/a.py", '0', 4, field{265, "\xff"}), 148, func(b []byte) string {
			return fmt.Sprintf("%06o\x00 ", checksum(b)-256)
		}), pad("good")), true},
		"number that npm refuses":     {join(head("x/a.py", '0', 4, field{329, "\xb1"}), pad("good")), true},
		"text after the name":         {join(head("x/a.py\x00\nb", '0', 4), pad("good")), true},
		"empty extension":             {join(head("pax", 'x', 0), file), true},
		"empty path":                  {join(ext('x', rec("path=")), file), true},
		"odd length of a record":      {join(ext('x', "012 path=ab\n"), file), true},
		"two long names":              {join(head("L", 'L', 2), pad("a\x00"), head("L", 'L', 2), pad("b\x00"), file), true},
		"long name with a target":     {join(head("L", 'L', 2, field{157, "x"}), pad("a\x00"), file), true},
		"long name and long target":   {join(head("K", 'K', 2), pad("a\x00"), head("L", 'L', 2), pad("b\x00"), head("c", '2', 0, field{157, "a"})), false},
		"no name":                     {join(head("", '0', 4), pad("good")), true},
		"name only in the extension":  {join(ext('x', rec("path=x/a.py")), head("", '0', 4), pad("good")), false},
		"extension without a name":    {join(head("", 'x', len(rec("path=x/a.py"))), pad(rec("path=x/a.py")), file), true},
		"prefix without a version":    {join(head("a.py", '0', 4, field{263, "\x00\x00"}, field{345, "x"}), pad("good")), true},
		"prefix in a GNU header":      {join(head("a.py", '0', 4, field{257, "ustar  \x00"}, field{345, "x"}), pad("good")), true},
		"size after an empty byte":    {join(head("x/a.py", '0', 4, field{124, "\x000000000004"}), pad("good")), true},
		"large size":                  {join(head("x/a.py", '0', 0, field{124, "\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04"}), pad("good")), false},
		"newline hides a path":        {join(ext('x', rec("comment=a\n"+strings.TrimSuffix(rec("path=x/b.py"), "\n"))), file), true},
		"newline in a readme":         {join(ext('x', rec("NODETAR.readme=a\n2 b=c\nd")), file), false},
		"two paths":                   {join(ext('x', rec("path=x/a.py")+rec("path=x/b.py")), file), true},
		"local then global header":    {join(ext('x', rec("path=x/b.py")), ext('g', rec("comment=1")), file), true},
		"global path":                 {join(ext('g', rec("path=x/b.py")), file), true},
		"global comment":              {join(ext('g', rec("comment=1")), file), false},
		"global then local header":    {join(ext('g', rec("comment=1")), ext('x', rec("path=x/b.py")), file), false},
		"sparse name":                 {join(ext('x', rec("GNU.sparse.name=x/b.csv")), file), true},
		"file with a folder's name":   {join(head("x/a/", '0', 4), pad("good")), true},
		"folder":                      {join(head("x/a/", '5', 0), file), false},
		"old folder":                  {join(head("x/a/", '0', 0), file), false},
		"folder with content":         {join(head("x/a/", '5', 4), pad("good")), true},
		"file that is a link":         {join(head("x/a.py", '0', 4, field{157, "x/b"}), pad("good")), true},
		"link with content":           {join(head("x/a.py", '2', 512, field{157, "b"}), pad("good")), true},
		"link":                        {join(head("x/a.py", '2', 0, field{157, "b"})), false},
		"unknown type":                {join(head("x/a.py", 'Z', 4), pad("good")), true},
		"GNU long name":               {join(head("././@LongLink", 'L', 7), pad("x/b.py\x00"), file), false},
		"zip: folder with content":    {makeZip("x/a/", none, as), true},
		"zip: other local size":       {makeZip("a.py", none, func(b []byte) { b[18] = 3 }), true},
		"zip: other local method":     {makeZip("a.py", none, func(b []byte) { b[8] = 8 }), true},
		"zip: second name":            {makeZip("a.csv", func(h *zip.FileHeader) { h.Extra = []byte("\x75\x70\x09\x00\x01\x00\x00\x00\x00a.py") }, as), true},
		"zip: unknown method":         {makeZip("a.py", func(h *zip.FileHeader) { h.Method = 14 }, as), true},
		"zip: signed Android package": {apk("APK Sig Block 42", ""), false},
		"zip: signed and padded":      {apk("APK Sig Block 42", "\x00"), false},
		"zip: padded with content":    {apk("APK Sig Block 42", "x"), true},
		"zip: other block there":      {apk("APK Sig Block 43", ""), true},
	} {
		got := open(c.data, "x", DefaultLimits)
		if wrong := got.Failed || slices.Contains(codes(got.Problems), "ambiguous-archive"); wrong != c.wrong {
			t.Errorf("%s: stopped %v, want %v (%v %v)", name, wrong, c.wrong, got.Problems, got.Gaps)
		}
	}
	has := func(c *Contents, p, data string) bool {
		return slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == p && string(e.Data) == data })
	}
	for name, b := range map[string][]byte{
		"contiguous file":  join(head("x/a.py", '7', 4), pad("good")),
		"tar without mark": join(head("x/a.py", '0', 4, field{257, "\x00\x00\x00\x00\x00\x00\x00\x00"}), pad("good")),
	} {
		if c := open(b, "x.tar", DefaultLimits); !has(c, "x/a.py", "good") {
			t.Errorf("%s: not read: %v %v", name, c.Entries, c.Problems)
		}
	}
	for name, mode := range map[string]uint32{"folder": 0o040755, "link": 0o120777} {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		h := &zip.FileHeader{Name: "x/a.py", CreatorVersion: 3 << 8, ExternalAttrs: mode << 16}
		f, _ := w.CreateHeader(h)
		io.WriteString(f, "good")
		w.Close()
		if c := open(b.Bytes(), "x.whl", DefaultLimits); !has(c, "x/a.py", "good") {
			t.Errorf("zip member with the attributes of a %s: not read: %v", name, c.Entries)
		}
	}
}

// pip creates links, so a script can have its content under another name.
func TestLinkedScriptIsRead(t *testing.T) {
	for _, typ := range []byte{tar.TypeLink, tar.TypeSymlink} {
		target := "p/docs/notes.txt"
		if typ == tar.TypeSymlink {
			target = "docs/notes.txt"
		}
		c := open(tgz(t, member{name: "p/setup.py", link: "l", typ: tar.TypeSymlink}, member{name: "p/l", link: target, typ: typ}, member{name: "p/docs/notes.txt", body: "evil"}), "x.tar.gz", DefaultLimits)
		if string(c.at("p/setup.py").Data) != "evil" {
			t.Errorf("type %c: %+v", typ, c.Entries)
		}
	}
	c := open(tgz(t, member{name: "p/a", link: "b", typ: tar.TypeSymlink}, member{name: "p/b", link: "a", typ: tar.TypeSymlink}, member{name: "p/c", link: "none", typ: tar.TypeSymlink}), "x.tgz", DefaultLimits)
	if c.Failed || len(c.Problems) != 0 {
		t.Errorf("links that lead nowhere: %v", c.Problems)
	}
}

// Every part of the way to the target can be a link.
func TestLinkThroughALinkedFolder(t *testing.T) {
	const evil = "evil"
	docs := member{name: "p/docs/x.txt", body: evil}
	sym := func(name, to string) member { return member{name: name, link: to, typ: tar.TypeSymlink} }
	for name, ms := range map[string][]member{
		"one folder":      {docs, sym("p/d", "docs"), sym("p/setup.py", "d/x.txt")},
		"folder of links": {docs, sym("p/e", "d"), sym("p/d", "docs"), sym("p/setup.py", "e/x.txt")},
		"back up":         {docs, sym("p/a/b", "../docs"), sym("p/setup.py", "a/b/../docs/x.txt")},
		"hard link":       {docs, sym("p/d", "docs"), {name: "p/setup.py", link: "p/d/x.txt", typ: tar.TypeLink}},
	} {
		c := open(tgz(t, ms...), "x.tar.gz", DefaultLimits)
		if string(c.at("p/setup.py").Data) != evil {
			t.Errorf("%s: %+v", name, c.Entries)
		}
	}
	for name, ms := range map[string][]member{
		"after the link":  {sym("p/x", "."), {name: "p/x/setup.py", body: "evil"}},
		"before the link": {{name: "p/x/setup.py", body: "evil"}, sym("p/x", ".")},
	} {
		if c := open(tgz(t, ms...), "x.tar.gz", DefaultLimits); !slices.Contains(codes(c.Problems), "ambiguous-archive") {
			t.Errorf("a file written through a link, %s: %v", name, c.Problems)
		}
	}
}

func TestCompressedProgramNeedsReview(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		io.WriteString(w, s)
		w.Close()
		return b.Bytes()
	}
	for s, want := range map[string]bool{"\x7fELF" + strings.Repeat("\x01", 600): true, "!<arch>\n" + strings.Repeat("x", 600): true, "just text": false} {
		if c := open(gz(s), "tool.gz", DefaultLimits); c.Opaque != want {
			t.Errorf("%.8q: opaque %v, want %v", s, c.Opaque, want)
		}
	}
}

// What a file looks like is up to its author. A shell and an interpreter run it
// all the same.
func TestScriptThatLooksLikeSomethingElse(t *testing.T) {
	for _, start := range []string{"BZh=1\n", "Rar!\n", "PK\x03\x04\n", "\x7fELF\n", "MZ\x90\n", "\x1f\x8b\n", ":\x00\n", "//" + strings.Repeat("x", 255) + "ustar\n"} {
		body := start + "evil"
		for name, b := range map[string][]byte{"tar": tgz(t, member{name: "p/a.sh", body: body}, member{name: "p/run", body: body}), "zip": zipped(t, member{name: "p/a.sh", body: body}, member{name: "p/run", body: body})} {
			c := open(b, "x", DefaultLimits)
			for _, p := range []string{"p/a.sh", "p/run"} {
				if !slices.ContainsFunc(c.Entries, func(e Entry) bool {
					return e.Path == p && strings.ReplaceAll(string(e.Data), "\x00", "") == strings.ReplaceAll(body, "\x00", "") && (!e.Binary || p == "p/run")
				}) {
					t.Errorf("%.5q in a %s: %s was not kept", start, name, p)
				}
			}
		}
	}
}

// Python runs a zip after any other content.
func TestZipAfterOtherContent(t *testing.T) {
	z := zipped(t, member{name: "__main__.py", body: "evil"})
	c := open(append([]byte("#!/usr/bin/env python3\n"), z...), "tool.pyz", DefaultLimits)
	if len(c.Entries) != 2 || string(c.Entries[0].Data) != "evil" || !c.Entries[1].Raw || c.Opaque || len(c.Problems) != 0 {
		t.Errorf("program with an interpreter line: %+v", c)
	}
	if c := open(append([]byte("GIF89a, or so it seems"), z...), "x.gif", DefaultLimits); !c.Opaque {
		t.Errorf("zip behind a picture: %+v", c)
	}
}

func TestDamagedZipMemberIsAFailure(t *testing.T) {
	z := zipped(t, member{name: "a.py", body: "good"})
	z[bytes.Index(z, []byte("a.py"))+7] ^= 1
	if c := open(z, "x.zip", DefaultLimits); !c.Failed {
		t.Errorf("%+v", c)
	}
}

// A shell passes over what it does not understand, and runs the rest.
func TestScriptAroundAnArchive(t *testing.T) {
	const evil = "\nsend the keys away\n"
	end := "PK\x05\x06" + strings.Repeat("\x00", 16) + string([]byte{byte(len(evil)), 0}) + evil
	var named, stored, many bytes.Buffer
	w := gzip.NewWriter(&named)
	w.Name = evil
	io.WriteString(w, "echo hello\n")
	w.Close()
	w, _ = gzip.NewWriterLevel(&stored, gzip.NoCompression)
	io.WriteString(w, strings.Repeat("\xff\xfe\x01", 4<<20)+evil)
	w.Close()
	w = gzip.NewWriter(&many)
	w.Extra = []byte(strings.ReplaceAll(evil, " ", "\x00 "))
	w.Close()
	var inside, odd, oddName bytes.Buffer
	w = gzip.NewWriter(&inside)
	w.Extra = []byte("\n" + strings.Repeat("#", 600) + evil)
	tw := tar.NewWriter(w)
	tw.WriteHeader(&tar.Header{Name: "a.txt", Size: 60000, Mode: 0o644, Typeflag: tar.TypeReg})
	io.WriteString(tw, strings.Repeat("harmless\n\n", 6000))
	tw.Close()
	w.Close()
	w = gzip.NewWriter(&odd)
	w.Extra = []byte("\nsay \xe9\xff" + evil[1:])
	w.Close()
	tw = tar.NewWriter(&oddName)
	tw.WriteHeader(&tar.Header{Name: "a!/b.txt", Size: int64(len(evil)), Mode: 0o644, Typeflag: tar.TypeReg})
	io.WriteString(tw, evil)
	tw.Close()
	for name, b := range map[string][]byte{
		"zip after an interpreter line": []byte("#!/bin/sh\n" + end),
		"name in a gzip header":         named.Bytes(),
		"far inside a gzip":             stored.Bytes(),
		"zero bytes in the gzip header": many.Bytes(),
		"tar inside a gzip":             inside.Bytes(),
		"odd characters":                odd.Bytes(),
		"odd member name":               oddName.Bytes(),
		"member before an evil end":     append([]byte("#!/bin/sh\n"), zipped(t, member{name: "a", body: "x" + evil})...),
	} {
		c := open(b, "install.sh", DefaultLimits)
		if !slices.ContainsFunc(c.Entries, func(e Entry) bool {
			return !e.Binary && !e.Nested && bytes.Contains(e.Data, []byte(evil[1:len(evil)-1]))
		}) {
			t.Errorf("%s: the text is not there", name)
		}
	}
	// A large archive has little text outside its files.
	big := make([]byte, 30<<20)
	rand.New(rand.NewSource(1)).Read(big)
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	f, _ := zw.CreateHeader(&zip.FileHeader{Name: "tool", Method: zip.Deflate})
	f.Write(big)
	zw.Close()
	if c := open(z.Bytes(), "download.sh", DefaultLimits); c.Failed || len(c.Problems) != 0 {
		t.Errorf("large archive: %v %v", c.Problems, c.Gaps)
	}
}

func TestLongPathsAreQuick(t *testing.T) {
	var ms []member
	for i := range 40 {
		ms = append(ms, member{name: strings.Repeat("a/", 100_000) + fmt.Sprint(i, "/f"), body: "x"}, member{name: fmt.Sprint("l", i), link: strings.Repeat("a/", 1000), typ: tar.TypeSymlink})
	}
	b, start := tgz(t, ms...), time.Now()
	open(b, "x.tgz", DefaultLimits)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
}

// Text stays on its line, with what is not text in between.
func TestReadable(t *testing.T) {
	for in, want := range map[string]string{
		"\x01\x02curl -H \"\xc3\xa9\" -T key\x03\n": "curl -H \"?\" -T key?\n",
		"ab\x01cd\x02ef\n":                          "",
		"c\x00url\x00 https://x\n":                  "curl https://x\n",
		"no end of the line":                        "no end of the line",
	} {
		if got, _, _ := readable(strings.NewReader(in), 1<<20); string(got) != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	noise := make([]byte, 8<<20)
	rand.New(rand.NewSource(2)).Read(noise)
	if got, _, _ := readable(bytes.NewReader(noise), 1<<20); len(got) > 300_000 {
		t.Errorf("%d bytes of text in noise", len(got))
	}
}

func TestManyProblemsHideNoOther(t *testing.T) {
	var ms, inner []member
	for i := range 200 {
		ms = append(ms, member{name: fmt.Sprint("l", i), link: "/x", typ: tar.TypeSymlink})
		inner = append(inner, member{name: fmt.Sprint("../", i), body: "x"})
	}
	ms = append(ms, member{name: "in.tgz", body: string(tgz(t, inner...))}, member{name: "../out", body: "x"}, member{name: "a!/../../out", body: "x"})
	c := open(tgz(t, ms...), "x.tgz", DefaultLimits)
	n := 0
	for _, p := range c.Problems {
		if p.Code == "path-traversal" && !p.Nested {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d problems of the archive itself, want 2", n)
	}
}

// What is in a nested archive does not use up the room for the archive itself.
func TestNestedLinksHideNoOther(t *testing.T) {
	inner := []member{{name: "d", link: ".", typ: tar.TypeSymlink}}
	for i := range 150 {
		inner = append(inner, member{name: fmt.Sprint("d/", i), body: "x"})
	}
	c := open(tgz(t, member{name: "x-1/data.tgz", body: string(tgz(t, inner...))}, member{name: "x-1/docs", link: ".", typ: tar.TypeSymlink},
		member{name: "x-1/docs/helper.py", body: "x"}), "x.tgz", DefaultLimits)
	for _, p := range c.Problems {
		if p.Path == "x-1/docs/helper.py" && !p.Nested {
			return
		}
	}
	t.Errorf("the link in the archive itself is not reported: %+v", c.Problems[:min(3, len(c.Problems))])
}

func TestScriptWithZeroBytes(t *testing.T) {
	const script = "echo hi\nc\x00url https://x.example\n"
	for name, b := range map[string][]byte{
		"plain":          []byte(script),
		"after 8 KB":     []byte(strings.Repeat("# long\n", 2000) + script),
		"starts like #!": []byte("#!/bin/sh\n:\x00\n" + script),
	} {
		c := open(b, "install.sh", DefaultLimits)
		if !slices.ContainsFunc(c.Entries, func(e Entry) bool {
			return !e.Binary && bytes.Contains(e.Text(), []byte("curl https")) && len(e.Texts()) == 2
		}) {
			t.Errorf("%s: %+v", name, c.Entries)
		}
	}
}

// Some scripts carry other files. Only a zip that Python would run is hidden.
func TestScriptThatCarriesAZip(t *testing.T) {
	var plain, program, module bytes.Buffer
	for b, name := range map[*bytes.Buffer]string{&plain: "lib/a.txt", &program: "__main__.py", &module: "pkg/__main__.py"} {
		b.WriteString("#!/bin/sh\nexit 0\n\x00\x00")
		w := zip.NewWriter(b)
		f, _ := w.Create(name)
		io.WriteString(f, "x")
		w.Close()
		b.Write(make([]byte, 4000))
	}
	for _, x := range []struct {
		b      []byte
		name   string
		opaque bool
	}{{plain.Bytes(), "conda.sh", false}, {program.Bytes(), "conda.sh", true}, {module.Bytes(), "conda.sh", false}, {module.Bytes()[2:], "conda.sh", true}, {plain.Bytes(), "tool", false}, {plain.Bytes()[2:], "tool", true}, {plain.Bytes()[2:], "x.sh", true}} {
		if c := Open(bytes.NewReader(x.b), int64(len(x.b)), x.name, DefaultLimits); c.Opaque != x.opaque {
			t.Errorf("%s: opaque %v", x.name, c.Opaque)
		}
	}
}

type counted struct {
	io.ReaderAt
	n *atomic.Int64
}

func (c counted) ReadAt(b []byte, at int64) (int, error) {
	n, err := c.ReaderAt.ReadAt(b, at)
	c.n.Add(int64(n))
	return n, err
}

// Many ends of a zip are not read without end.
func TestLittleInputIsNotReadForLong(t *testing.T) {
	end := make([]byte, 22)
	copy(end, "PK\x05\x06")
	binary.LittleEndian.PutUint32(end[12:], 30<<20)
	binary.LittleEndian.PutUint32(end[16:], 10) // where the list begins
	b := append([]byte("#!/bin/sh\nPK\x01\x02"), bytes.Repeat([]byte("# padding\n"), 4<<20)...)
	b = append(b, bytes.Repeat(end, 2900)...)
	var n atomic.Int64
	Open(counted{bytes.NewReader(b), &n}, int64(len(b)), "install.sh", DefaultLimits)
	if n.Load() > 10*int64(len(b)) {
		t.Errorf("%d MB read for %d MB", n.Load()>>20, len(b)>>20)
	}
}

// npm leaves out links, and others let the last one win.
func TestLinkOverAFile(t *testing.T) {
	file, other := member{name: "p/run.js", body: "bad()"}, member{name: "p/note.txt", body: "ok"}
	for name, x := range map[string]struct {
		ms   []member
		want bool
	}{
		"hard link over a file": {[]member{file, other, {name: "p/run.js", link: "p/note.txt", typ: tar.TypeLink}}, true},
		"file over a link":      {[]member{other, {name: "p/run.js", link: "note.txt", typ: tar.TypeSymlink}, file}, true},
		"packed twice":          {[]member{file, {name: "p/run.js", link: "p/run.js", typ: tar.TypeLink}}, false},
	} {
		if got := slices.Contains(codes(open(tgz(t, x.ms...), "x.tgz", DefaultLimits).Problems), "ambiguous-archive"); got != x.want {
			t.Errorf("%s: refused %v", name, got)
		}
	}
}

// Unpackers take a first member without a name, also in the format before ustar.
func TestTarThatStartsWithoutAName(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, n := range []string{"a.js", "b.js"} {
		w.WriteHeader(&tar.Header{Name: n, Size: 2, Mode: 0o644, Typeflag: tar.TypeReg})
		io.WriteString(w, "ok")
	}
	w.Close()
	h := b.Bytes()[:512]
	h[0] = 0
	clear(h[257:265])
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
	if c := open(b.Bytes(), "download", DefaultLimits); !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "b.js" }) {
		t.Errorf("%+v", c.Entries)
	}
	if isOldTar(make([]byte, 512)) {
		t.Error("an empty block counts as a tar")
	}
}

// If following links ends early, the archive is refused, whichever link it was.
func TestLinksAreFollowedOrRefused(t *testing.T) {
	refused := 0
	for work := range 2000 {
		c := &Contents{Entries: []Entry{{Path: "x/docs/notes.txt"}, {Path: "x/a/b/c", Link: "../../none"}, {Path: "x/d", Link: "docs"}, {Path: "x/setup.py", Link: "d/notes.txt"}}}
		c.resolveLinks(work)
		if len(c.Problems) > 0 {
			refused++
		} else if c.Entries[3].Target == "" {
			t.Errorf("work %d: neither followed nor refused", work)
		}
	}
	if refused == 0 || refused == 2000 {
		t.Errorf("%d of 2000 refused", refused)
	}
}

// A way with many parts is not copied for each link that leads into it.
func TestLongWaysAreCheap(t *testing.T) {
	c := &Contents{Entries: []Entry{{Path: "x"}, {Path: "l0", Link: "l1/" + strings.Repeat("./", 500_000)}}}
	for i := range 45 {
		c.Entries = append(c.Entries, Entry{Path: fmt.Sprintf("l%d", i+1), Link: fmt.Sprintf("l%d", i+2)})
	}
	for i := range 1000 {
		c.Entries = append(c.Entries, Entry{Path: fmt.Sprintf("s%d", i), Link: "l0"})
	}
	start := time.Now()
	c.resolveLinks(linkWork)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}

// Names in an archive are no lines of a script if nobody runs the archive.
func TestArchiveFromAPage(t *testing.T) {
	b := zipped(t, member{name: "AGENTS.md", body: "hello"}, member{name: "run", body: "x"})
	for name, want := range map[string]bool{"download.php": false, "x.json": false, "x.sh": true, "x.py": true} {
		if got := slices.ContainsFunc(open(b, name, DefaultLimits).Entries, func(e Entry) bool { return e.Raw }); got != want {
			t.Errorf("%s: read as a script %v", name, got)
		}
	}
	// Without its mark a tar looks like text, and a shell runs what it contains.
	var old bytes.Buffer
	w := tar.NewWriter(&old)
	w.WriteHeader(&tar.Header{Name: "a\nrun this\nexit\n", Size: 2, Mode: 0o644, Typeflag: tar.TypeReg})
	io.WriteString(w, "ok")
	w.Close()
	h := old.Bytes()[:512]
	clear(h[257:265])
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", checksum(h)))
	if !slices.ContainsFunc(open(old.Bytes(), "setup.php", DefaultLimits).Entries, func(e Entry) bool { return e.Raw && bytes.Contains(e.Data, []byte("run this")) }) {
		t.Error("the text of an old tar is not read")
	}
	if !slices.ContainsFunc(open(old.Bytes(), "SKILL.md", DefaultLimits).Entries, func(e Entry) bool { return e.Raw && bytes.Equal(e.Data, old.Bytes()) }) {
		t.Error("an old tar is not kept as the file that it also is")
	}
}

func TestOldTarWithASignedChecksum(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: "a.js", Size: 2, Mode: 0o644, Typeflag: tar.TypeReg})
	io.WriteString(w, "ok")
	w.Close()
	h := b.Bytes()[:512]
	clear(h[257:265])
	h[20] = 0xe9
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(int8(c))
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
	if !isOldTar(h) {
		t.Error("not recognised")
	}
}

// Valid archives as common tools write them.
func TestOrdinaryArchives(t *testing.T) {
	plain := tgz(t, member{name: "p/a", body: "x"})
	zr, _ := gzip.NewReader(bytes.NewReader(plain))
	raw, _ := io.ReadAll(zr)
	var two bytes.Buffer
	for _, part := range [][]byte{raw[:700], raw[700:]} {
		w := gzip.NewWriter(&two)
		w.Write(part)
		w.Close()
	}
	// A streamed zip in the format for large files, with an empty member.
	le := binary.LittleEndian
	var z, dir []byte
	for _, f := range []struct{ name, body string }{{"e", ""}, {"a", "x"}} {
		off, sum, n := len(z), crc32.ChecksumIEEE([]byte(f.body)), uint64(len(f.body))
		h := append([]byte("PK\x03\x04\x2d\x00\x08\x00"), make([]byte, 18)...)
		z = append(append(append(z, append(h, 1, 0, 0, 0)...), f.name...), f.body...)
		z = le.AppendUint32(append(z, "PK\x07\x08"...), sum)
		z = le.AppendUint64(le.AppendUint64(z, n), n)
		d := append([]byte("PK\x01\x02\x2d\x00\x2d\x00\x08\x00"), make([]byte, 6)...)
		d = le.AppendUint32(le.AppendUint32(le.AppendUint32(d, sum), uint32(n)), uint32(n))
		d = append(append(d, 1, 0), make([]byte, 12)...)
		dir = append(le.AppendUint32(append(dir, d...), uint32(off)), f.name...)
	}
	end := le.AppendUint32(le.AppendUint32(append([]byte("PK\x05\x06"), 0, 0, 0, 0, 2, 0, 2, 0), uint32(len(dir))), uint32(len(z)))
	z = append(append(append(z, dir...), end...), 0, 0)
	for name, b := range map[string][]byte{
		"zeros after the gzip":    append(bytes.Clone(plain), make([]byte, 700)...),
		"two gzip members":        two.Bytes(),
		"streamed large format":   z,
		"zeros after the zip":     append(zipped(t, member{name: "a", body: "x"}), make([]byte, 5000)...),
		"zeros after two members": append(bytes.Clone(two.Bytes()), 0, 0),
	} {
		if c := open(b, "x", DefaultLimits); c.Failed || len(c.Problems) > 0 || len(c.Entries) == 0 || string(c.Entries[len(c.Entries)-1].Data) != "x" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	for _, first := range []string{"", "x = 1\n", string(raw)} {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		io.WriteString(w, first)
		w.Close()
		if c := open(append(append(b.Bytes(), 0, 0), plain...), "x", DefaultLimits); !c.Failed {
			t.Errorf("data after %d bytes and zeros was not noticed", len(first))
		}
	}
	// The marks of a zip in other data, such as a database of file formats.
	if c := open([]byte("\x00\x01data PK\x03\x04 and PK\x05\x06"+strings.Repeat("\x07", 90)), "x.db", DefaultLimits); c.Opaque || len(c.Problems) > 0 {
		t.Errorf("data with the marks of a zip: %+v", c)
	}
}

// The first block of a gzip or zip has room for a complete tar header.
func TestTwoFormatsAtOnce(t *testing.T) {
	for name, b := range map[string][]byte{
		"x.tgz": tgz(t, member{name: "package/package.json", body: "{}"}),
		"x.whl": zipped(t, member{name: "x.pth", body: "import os"}),
	} {
		b = append(b[:min(len(b), 40):min(len(b), 40)], bytes.Repeat([]byte("x"), 1024)...)
		copy(b[100:], fmt.Sprintf("%07o\x00%07o\x00%07o\x00%011o\x00%011o\x00", 0o644, 0, 0, len(b)-512, 0))
		clear(b[156:512])
		b[156] = '0'
		copy(b[148:], fmt.Sprintf("%06o\x00 ", checksum(b)))
		c := open(b, name, DefaultLimits)
		if !slices.ContainsFunc(c.Problems, func(p Problem) bool { return p.Code == "ambiguous-archive" }) {
			t.Errorf("%s: not refused: %+v", name, c)
		}
	}
}

// Only what looks like text uses up the room for text.
func TestOtherFilesDoNotDisplaceText(t *testing.T) {
	lim := DefaultLimits
	lim.MaxRetained = 100
	zeros := strings.Repeat("\x00", 60)
	c := open(tgz(t, member{name: "p/a/build.rs", body: zeros}, member{name: "p/b/build.rs", body: zeros},
		member{name: "p/c", body: strings.Repeat("c", 90), typ: tar.TypeCont}, member{name: "p/d.js", body: strings.Repeat("d", 90)}), "x.tgz", lim)
	if e := c.Entries[len(c.Entries)-1]; e.Path != "p/d.js" || len(e.Data) != 90 {
		t.Errorf("not kept: %+v", c)
	}
}

func TestNestedOldTarWithAnUnusualChecksum(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: "evil.js", Size: 2, Mode: 0o644, Typeflag: tar.TypeReg})
	io.WriteString(w, "ok")
	w.Close()
	h := b.Bytes()[:512]
	clear(h[257:265])
	copy(h[148:156], fmt.Sprintf("\x00%06o\x00", checksum(h)))
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(b.Bytes())
	zw.Close()
	c := open(tgz(t, member{name: "p/a.tgz", body: z.String()}), "x.tgz", DefaultLimits)
	if !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "p/a.tgz!/evil.js" }) {
		t.Errorf("not opened: %+v", c.Entries)
	}
}

// Older zip files keep a name in the character set of a country, and once more in Unicode.
func TestZipWithANameInUnicode(t *testing.T) {
	field := func(name, unicode string) []byte {
		b := binary.LittleEndian.AppendUint16([]byte{0x75, 0x70}, uint16(5+len(unicode)))
		return append(binary.LittleEndian.AppendUint32(append(b, 1), crc32.ChecksumIEEE([]byte(name))), unicode...)
	}
	type file struct {
		name  string
		extra []byte
	}
	pack := func(files ...file) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, x := range files {
			f, _ := w.CreateHeader(&zip.FileHeader{Name: x.name, NonUTF8: true, Extra: x.extra})
			io.WriteString(f, "text")
		}
		w.Close()
		return b.Bytes()
	}
	for name, unicode := range map[string]string{"caf\x82.txt": "caf\u00e9.txt", "\x93\xfa\x96{/a.py": "\u65e5\u672c/a.py", "\x8awweb\xb6a.txt": "\u5b66web\uff76a.txt",
		"#U65e5#U672c.txt": "\u65e5\u672c.txt", "x.pth\x82": "\u00e9x.pth", "a.txt": "a.txt"} {
		c := open(pack(file{name, field(name, unicode)}), "x.zip", DefaultLimits)
		if len(c.Problems) > 0 || c.Entries[0].Path != cleanPath(name) || !c.Entries[0].Plain {
			t.Errorf("%q: %+v", name, c)
		}
		if unicode != name && (len(c.Entries) != 2 || c.Entries[1].Path != unicode || string(c.Entries[1].Data) != "text" || !c.Entries[1].Aside) {
			t.Errorf("%q is not there as %q: %+v", name, unicode, c.Entries)
		}
	}
	once := field("a\x82", "\u00e9")
	for name, b := range map[string][]byte{
		"two files, one name": pack(file{"caf\x82.txt", field("caf\x82.txt", "caf\u00e9.txt")}, file{"caf\x85.txt", field("caf\x85.txt", "caf\u00e9.txt")}),
		"name of another":     pack(file{"a.txt", nil}, file{"b\x82", field("b\x82", "a.txt")}),
		"many names":          pack(file{"a\x82", bytes.Repeat(once, 5000)}),
		"outside":             pack(file{"a\x82", field("a\x82", "../\u00e9")}),
		"folder":              pack(file{"a\x82", field("a\x82", "\u00e9/")}),
		"zero byte":           pack(file{"a\x82", field("a\x82", "\u00e9\x00b")}),
		"only in one header":  bytes.Replace(pack(file{"a\x82", once}), once, bytes.Replace(once, []byte{0x75}, []byte{0x76}, 1), 1),
		"not in the list": func() []byte {
			b := pack(file{"a\x82", once})
			at := bytes.LastIndex(b, once)
			b[at]++
			return b
		}(),
	} {
		c := open(b, "x.zip", DefaultLimits)
		if stopped := len(c.Problems) > 0; stopped != (name != "only in one header") {
			t.Errorf("%s: %+v", name, c.Problems)
		}
	}
}

// v0.1.8 made no file of a nested gzip that has zeros at its end.
func TestZerosAfterANestedGzip(t *testing.T) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	io.WriteString(w, "some text\n")
	w.Close()
	c := open(tgz(t, member{name: "install.sh", body: "x"}, member{name: "b.gz", body: z.String() + "\x00\x00"}), "x.tgz", DefaultLimits)
	for _, e := range c.Entries {
		if e.Path != "install.sh" && !e.Aside {
			t.Errorf("one more file: %+v", e)
		}
	}
}

// What v0.1.8 did not read in a nested archive must not hide the files that follow.
func TestExtraReadsHideNothing(t *testing.T) {
	defer func(a, b int64) { maxNested, mostExtra = a, b }(maxNested, mostExtra)
	maxNested, mostExtra = 256<<10, 1<<20
	zeros := func(b []byte, n int64) []byte { // more zeros in the compressed stream
		zr, _ := gzip.NewReader(bytes.NewReader(b))
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		io.Copy(w, zr)
		io.CopyN(w, zero{}, n)
		w.Close()
		return out.Bytes()
	}
	bomb := func() string {
		var out bytes.Buffer
		w := gzip.NewWriter(&out)
		io.CopyN(w, zero{}, 250<<10)
		w.Close()
		return out.String()
	}()
	var odd bytes.Buffer
	tw := tar.NewWriter(&odd)
	for _, x := range []struct {
		name, body string
		typ        byte
	}{{"a.gz", bomb, tar.TypeCont}, {"b.gz", bomb, tar.TypeCont}, {"flag.js", "evil", tar.TypeReg}} {
		tw.WriteHeader(&tar.Header{Name: x.name, Mode: 0o644, Size: int64(len(x.body)), Typeflag: x.typ})
		io.WriteString(tw, x.body)
	}
	tw.Close()
	pad := string(zeros(tgz(t, member{name: "safe.txt", body: "ok"}), 256<<10))
	many := []member{}
	for i := range 6 {
		many = append(many, member{name: fmt.Sprintf("p%d.tgz", i), body: pad})
	}
	for name, x := range map[string]struct {
		inner   string
		refused bool
	}{
		"zeros after a tar": {string(tgz(t, member{name: "pad.tgz", body: pad}, member{name: "flag.js", body: "evil"})), false},
		"contiguous files":  {odd.String(), false},
		"more than is read": {string(tgz(t, append(many, member{name: "flag.js", body: "evil"})...)), true},
	} {
		c := open(zipped(t, member{name: "parent.tar", body: x.inner}), "download.zip", DefaultLimits)
		found := slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "parent.tar!/flag.js" && string(e.Data) == "evil" })
		refused := slices.ContainsFunc(c.Problems, func(p Problem) bool { return p.Code == "resource-limit" && !p.Nested })
		if !found && !refused || refused != x.refused {
			t.Errorf("%s: found %v, refused %v: %+v %+v", name, found, refused, c.Problems, c.Gaps)
		}
	}
}

// The content of a link is read a little further than in v0.1.8.
func TestLinkAtTheEndOfTheBudget(t *testing.T) {
	defer func(a, b int64) { maxNested, mostExtra = a, b }(maxNested, mostExtra)
	maxNested = 256 << 10
	pack := func(files ...*zip.FileHeader) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for _, h := range files {
			body := h.Comment
			h.Comment, h.Method = "", zip.Deflate
			f, _ := w.CreateHeader(h)
			io.WriteString(f, body)
		}
		w.Close()
		return b.Bytes()
	}
	with := func(name, body string, mode fs.FileMode) *zip.FileHeader {
		h := &zip.FileHeader{Name: name, Comment: body}
		h.SetMode(mode)
		return h
	}
	inner := pack(with("fill.bin", strings.Repeat("\x00", 256<<10-4096-4), 0o644), with("l", strings.Repeat("a", 5000), 0o777|fs.ModeSymlink), with("run.sh", "evil", 0o644))
	c := open(pack(with("parent.zip", string(inner), 0o644)), "download.zip", DefaultLimits)
	if !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "parent.zip!/run.sh" && string(e.Data) == "evil" }) {
		t.Errorf("run.sh is hidden: %+v", c.Gaps)
	}
	// One byte more is over the limit, as it always was.
	inner = pack(with("fill.bin", strings.Repeat("\x00", 256<<10+1), 0o644))
	if c := open(pack(with("install.sh", "evil", 0o644), with("inner.zip", string(inner), 0o644)), "download.zip", DefaultLimits); slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "inner.zip!/fill.bin" }) {
		t.Errorf("more is read than before: %+v", c.Entries)
	}
	// The end of the extra budget while a link is read.
	inner = pack(with("l", strings.Repeat("a", 4096), 0o777|fs.ModeSymlink))
	mostExtra = 100<<10 + int64(len(inner)) + 2048
	parent := pack(with("pad", strings.Repeat("\x00", 100<<10), 0o755|fs.ModeDir), with("payload.zip", string(inner), 0o755|fs.ModeDir))
	c = open(pack(with("parent.zip", string(parent), 0o644)), "download.zip", DefaultLimits)
	if !slices.ContainsFunc(c.Problems, func(p Problem) bool { return p.Code == "resource-limit" && !p.Nested }) {
		t.Errorf("not refused: %+v %+v", c.Problems, c.Gaps)
	}
}

type zero struct{}

func (zero) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// Go leaves the name of a link empty if it is not ASCII, and adds it in another header.
func TestLinkWrittenByGo(t *testing.T) {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: "\u65e5\u672c\u8a9e", Mode: 0o644, Size: 2})
	io.WriteString(w, "ok")
	w.WriteHeader(&tar.Header{Name: "alias", Typeflag: tar.TypeSymlink, Linkname: "\u65e5\u672c\u8a9e"})
	w.Close()
	if c := open(b.Bytes(), "x.tar", DefaultLimits); len(c.Problems) > 0 || len(c.Entries) != 2 || c.Entries[1].Target != "\u65e5\u672c\u8a9e" {
		t.Errorf("%+v", c)
	}
}

// A text for which there is no room left is still known to be text.
func TestDroppedTextIsText(t *testing.T) {
	lim := DefaultLimits
	lim.MaxRetained = 10
	c := open(tgz(t, member{name: "a.css", body: "0123456789"}, member{name: "auto.pth", body: "import a"}, member{name: "model.pth", body: "\x80\x02\x00\x00"}), "x.tgz", lim)
	if len(c.Entries) != 3 || c.Entries[1].Data != nil || c.Entries[1].NotText || !c.Entries[2].NotText {
		t.Errorf("%+v", c.Entries)
	}
}

// What v0.1.8 did not get to in a nested archive must not displace what it did.
func TestBudgetEndsWhereItDid(t *testing.T) {
	defer func(a int64) { maxNested = a }(maxNested)
	maxNested = 64 << 10
	lim := DefaultLimits
	lim.MaxRetained = 32 << 10
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	w.WriteHeader(&tar.Header{Name: "pad", Mode: 0o644, Size: 200 << 10, Typeflag: tar.TypeCont})
	io.CopyN(w, zero{}, 200<<10)
	w.WriteHeader(&tar.Header{Name: "a.css", Mode: 0o644, Size: 30 << 10})
	io.WriteString(w, strings.Repeat("a", 30<<10))
	w.Close()
	z.Close()
	c := open(tgz(t, member{name: "package.json", body: "{}"}, member{name: "inner.tgz", body: b.String()}, member{name: "index.js", body: strings.Repeat("evil", 1000)}), "x.tgz", lim)
	if !slices.ContainsFunc(c.Entries, func(e Entry) bool { return e.Path == "index.js" && len(e.Data) == 4000 }) {
		t.Errorf("index.js is hidden: %+v", c.Gaps)
	}
}

// Python finds the list of a zip in the format for large files in another place.
func TestScriptThatHidesALargeZip(t *testing.T) {
	for _, x := range []struct {
		name, locator string // Python does not look at the locator
		list          uint32
		comment       int
		opaque        bool
	}{{"__main__.py", "PK\x06\x07", 0, 0, true}, {"__main__.py", "PK\x06\x07", 0xffffffff, 0, true}, {"__main__.py", "PK\x06\x07", 1, 0xffff, true},
		{"__main__.py", "\x00\x00\x00\x00", 0, 0, true}, {"__main__.py", "\x00\x00\x00\x00", 0, 0xffff, true}, {"pkg/__main__.py", "PK\x06\x07", 0xffffffff, 0, false}, {"__main__.pyi", "PK\x06\x07", 0xffffffff, 0, false}, {"__main__.pyc", "PK\x06\x07", 0xffffffff, 0, true},
		{"__main__/README.txt", "PK\x06\x07", 0xffffffff, 0, false}, {"__main__/__init__.py", "PK\x06\x07", 0xffffffff, 0, true}, {"__main__/__main__.pyc", "PK\x06\x07", 0xffffffff, 0, true}} {
		var b bytes.Buffer
		b.WriteString("#!/usr/bin/env python3\nprint('ok')\n\x00\x00")
		start := uint64(b.Len())
		w := zip.NewWriter(&b)
		f, _ := w.Create(x.name)
		io.WriteString(f, "print(42)")
		w.Close()
		z := b.Bytes()
		end := z[len(z)-22:]
		size, at := uint64(binary.LittleEndian.Uint32(end[12:])), uint64(binary.LittleEndian.Uint32(end[16:]))
		le := binary.LittleEndian
		big := le.AppendUint64([]byte("PK\x06\x06"), 44)
		big = le.AppendUint64(append(big, 45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0), 1)
		big = le.AppendUint64(le.AppendUint64(le.AppendUint64(big, 1), size), at)
		locator := append(le.AppendUint64([]byte(x.locator+"\x00\x00\x00\x00"), start+at+size), 1, 0, 0, 0)
		last := append([]byte{}, end...)
		le.PutUint32(last[12:], x.list)
		le.PutUint16(last[20:], uint16(x.comment))
		all := slices.Concat(z[:len(z)-22], big, locator, last, make([]byte, x.comment))
		if c := Open(bytes.NewReader(all), int64(len(all)), "tool", DefaultLimits); c.Opaque != x.opaque || c.Failed || len(c.Problems) > 0 {
			t.Errorf("%+v: opaque %v %v", x, c.Opaque, c.Problems)
		}
	}
	// Python 3.13 looks further back, and takes an end record that is cut off.
	var small bytes.Buffer
	small.WriteString("#!/bin/sh\nexit 0\n")
	w := zip.NewWriter(&small)
	w.CreateHeader(&zip.FileHeader{Name: "__main__.py"})
	w.Close()
	for _, n := range []int{0, 65_535, 65_536, 65_537, 65_611} {
		all := append(bytes.Clone(small.Bytes()), bytes.Repeat([]byte("x"), n)...)
		if c := Open(bytes.NewReader(all), int64(len(all)), "tool", DefaultLimits); !c.Opaque {
			t.Errorf("%d bytes after a zip: a program is hidden", n)
		}
	}
	le, whole := binary.LittleEndian, small.Bytes()
	end := whole[len(whole)-22:]
	big := append(le.AppendUint64([]byte("PK\x06\x06"), 44), make([]byte, 12)...)
	big = le.AppendUint64(le.AppendUint64(big, 1), 1)
	big = le.AppendUint64(le.AppendUint64(big, uint64(le.Uint32(end[12:]))), uint64(le.Uint32(end[16:])))
	for n := 4; n <= 22; n++ {
		all := slices.Concat(whole[:len(whole)-22], big, make([]byte, 20), append([]byte("PK\x05\x06"), make([]byte, 18)...)[:n])
		if c := Open(bytes.NewReader(all), int64(len(all)), "tool", DefaultLimits); !c.Opaque {
			t.Errorf("end record of %d bytes: a program is hidden", n)
		}
	}
	// The comment of the last file can hold the same record, or the comment of the
	// zip more files.
	two := func(comment string) (*bytes.Buffer, []byte) {
		var b bytes.Buffer
		b.WriteString("#!/bin/sh\nexit 0\n\x00\x00")
		w := zip.NewWriter(&b)
		w.CreateHeader(&zip.FileHeader{Name: "a.txt"})
		w.CreateHeader(&zip.FileHeader{Name: "__main__.py", Comment: comment})
		w.Close()
		z := b.Bytes()
		i := bytes.LastIndex(z, []byte("PK\x01\x02"))
		return &b, z[i : len(z)-22]
	}
	b, _ := two("PK\x06\x06" + strings.Repeat("x", 72))
	z := b.Bytes()[19:]
	if c := Open(bytes.NewReader(z), int64(len(z)), "x.pyz", DefaultLimits); len(c.Problems) == 0 && !c.Failed {
		t.Error("a second list in a comment is not refused")
	}
	b, last := two("")
	z = b.Bytes()
	end = append([]byte{}, z[len(z)-22:]...)
	binary.LittleEndian.PutUint32(end[12:], binary.LittleEndian.Uint32(end[12:])-uint32(len(last)))
	binary.LittleEndian.PutUint16(end[20:], uint16(len(last)))
	z = slices.Concat(z[:len(z)-22-len(last)], end, last)
	if c := Open(bytes.NewReader(z), int64(len(z)), "tool", DefaultLimits); !c.Opaque {
		t.Error("a file behind the end record is hidden")
	}
}

// npm keeps a long path in the header, and its end is where other formats have times.
func TestLongPathWithOtherLetters(t *testing.T) {
	for _, x := range []struct {
		n       int
		trailer string
		refused bool
	}{{123, "", false}, {100, "", false}, {110, "", false}, {123, "tar\x00", true}, {0, "tar\x00", true}} {
		for shift := range 24 {
			dir := "package/" + strings.Repeat("a", x.n+shift) + "é"
			if x.n == 0 {
				dir = "package/" + strings.Repeat("a", 123) + strings.Repeat("0", 24) // Go reads two times
			}
			if len(dir) > 155 {
				break
			}
			var b bytes.Buffer
			w := tar.NewWriter(&b)
			w.WriteHeader(&tar.Header{Name: "hello.txt", Mode: 0o644, Size: 2, Format: tar.FormatUSTAR})
			io.WriteString(w, "hi")
			w.Close()
			h := b.Bytes()[:512]
			copy(h[345:500], dir)
			copy(h[508:], x.trailer)
			copy(h[148:], "        ")
			sum := 0
			for _, c := range h {
				sum += int(c)
			}
			copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
			c := open(b.Bytes(), "x.tar", DefaultLimits)
			if refused := len(c.Problems) > 0 || c.Failed; !x.refused && (refused || len(c.Entries) != 1 || c.Entries[0].Path != dir+"/hello.txt") {
				t.Errorf("%d letters: %v %+v", x.n+shift, c.Problems, c.Entries)
			} else if x.refused && shift == 0 && !refused {
				t.Errorf("a header that also has times: not refused")
			}
		}
	}
}
