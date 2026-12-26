package artifact

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"
)

// Limits bound the work an artifact can cause.
type Limits struct {
	MaxFiles    int   // members across all nesting levels
	MaxFileSize int64 // bytes retained per text file
	MaxRetained int64 // text bytes retained in total
	MaxUnpacked int64 // bytes decompressed in total
	MaxDepth    int   // nested archive levels
}

// DefaultLimits suit package-manager artifacts.
var DefaultLimits = Limits{
	MaxFiles:    200_000,
	MaxFileSize: 8 << 20,
	MaxRetained: 256 << 20,
	MaxUnpacked: 4 << 30,
	MaxDepth:    3,
}

var errLimit = errors.New("limit exceeded")

type opener struct {
	Limits
	out      *Contents
	retained int64
	unpacked int64
}

// Open reads an artifact. Nothing is executed or written to disk. Malformed
// input is reported in Contents rather than as an error, because it is evidence.
func Open(r io.ReaderAt, size int64, name string, lim Limits) *Contents {
	o := &opener{Limits: lim, out: &Contents{}}
	if err := o.open(io.NewSectionReader(r, 0, size), name, "", 0); err != nil {
		if errors.Is(err, errLimit) {
			o.out.problem("resource-limit", name, "archive exceeds unpacking limits (possible archive bomb)")
		} else {
			o.out.Failed = true
			o.out.gap("unreadable", name, err.Error())
		}
	}
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, 0)
	f := Sniff(head[:n])
	o.out.Opaque = f == fmtOpaque || f == FmtNative
	return o.out
}

// Collect builds Contents from files that are already separated, such as git blobs.
type Collector struct{ o opener }

// NewCollector returns a Collector with the given limits.
func NewCollector(lim Limits) *Collector {
	return &Collector{opener{Limits: lim, out: &Contents{}}}
}

// Add records one file. Nested archives are opened.
func (c *Collector) Add(p string, exec bool, link string, size int64, r io.Reader) error {
	if link != "" {
		return c.o.link(p, link)
	}
	return c.o.member(p, exec, size, r, 0)
}

// Gap records something that could not be collected.
func (c *Collector) Gap(code, p, detail string) { c.o.out.gap(code, p, detail) }

// Contents returns what was collected.
func (c *Collector) Contents() *Contents { return c.o.out }

// Format names a recognised container or executable format.
type Format string

const (
	fmtGzip    Format = "gzip"
	fmtBzip2   Format = "bzip2"
	fmtZip     Format = "zip"
	fmtTar     Format = "tar"
	fmtOpaque  Format = "opaque-archive"
	FmtNative  Format = "native-executable"
	FmtUnknown Format = ""
)

// Sniff identifies content from its leading bytes (512 are enough).
func Sniff(b []byte) Format {
	has := func(s string) bool { return bytes.HasPrefix(b, []byte(s)) }
	switch {
	case has("\x1f\x8b"):
		return fmtGzip
	case has("BZh"):
		return fmtBzip2
	case has("PK\x03\x04"), has("PK\x05\x06"):
		return fmtZip
	case len(b) >= 262 && string(b[257:262]) == "ustar":
		return fmtTar
	case has("\xfd7zXZ\x00"), has("\x28\xb5\x2f\xfd"), has("7z\xbc\xaf\x27\x1c"), has("Rar!"),
		has("xar!"), has("!<arch>\n"), has("\xed\xab\xee\xdb"), has("\xd0\xcf\x11\xe0"):
		return fmtOpaque
	case has("\x7fELF"), has("\xfe\xed\xfa\xce"), has("\xfe\xed\xfa\xcf"), has("\xce\xfa\xed\xfe"),
		has("\xcf\xfa\xed\xfe"), has("\xca\xfe\xba\xbe") && len(b) > 7 && b[7] < 0x20:
		return FmtNative
	case has("MZ") && len(b) >= 64 && !utf8.Valid(b[:64]), has("MZ\x90"):
		return FmtNative
	}
	return FmtUnknown
}

// IsArchive reports whether the format is any kind of container.
func (f Format) IsArchive() bool {
	return f == fmtGzip || f == fmtBzip2 || f == fmtZip || f == fmtTar || f == fmtOpaque
}

// IsPackage reports whether npm, pip or cargo could unpack r as a package: a zip
// or a tar, not a single file that is merely compressed.
func IsPackage(r io.ReaderAt, size int64) bool {
	s := io.NewSectionReader(r, 0, size)
	head := make([]byte, 512)
	n, _ := s.ReadAt(head, 0)
	var in io.Reader
	switch head = head[:n]; Sniff(head) {
	case fmtZip:
		return true
	case fmtGzip:
		zr, err := gzip.NewReader(s)
		if err != nil {
			return false
		}
		in = zr
	case fmtBzip2:
		in = bzip2.NewReader(s)
	default:
		in = s
	}
	head, _ = bufio.NewReader(in).Peek(512)
	return Sniff(head) == fmtTar || isOldTar(head)
}

func (o *opener) open(r *io.SectionReader, name, prefix string, depth int) error {
	head := make([]byte, 512)
	n, err := r.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return err
	}
	switch Sniff(head[:n]) {
	case fmtGzip:
		zr, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		return o.stream(zr, trimExt(name, ".gz", ".tgz", ".crate"), prefix, depth)
	case fmtBzip2:
		return o.stream(bzip2.NewReader(r), trimExt(name, ".bz2", ".tbz2"), prefix, depth)
	case fmtTar:
		return o.tar(r, prefix, depth)
	case fmtZip:
		return o.zip(r, prefix, depth)
	case fmtOpaque:
		o.out.Files++
		o.out.gap("unsupported-container", prefix+path.Base(name), "container format is not supported, contents were not inspected")
		return nil
	}
	return o.member(prefix+path.Base(name), false, r.Size(), r, depth)
}

// stream handles decompressed data, which is a tar or a single file.
func (o *opener) stream(r io.Reader, name, prefix string, depth int) error {
	br := bufio.NewReaderSize(&countReader{r: r, o: o}, 64<<10)
	head, _ := br.Peek(512)
	if Sniff(head) == fmtTar || isOldTar(head) {
		return o.tar(br, prefix, depth)
	}
	return o.member(prefix+path.Base(name), false, -1, br, depth)
}

// isOldTar recognises pre-POSIX tar headers, which carry no magic, by checksum.
func isOldTar(b []byte) bool {
	if len(b) < 512 || b[0] == 0 {
		return false
	}
	var want int64
	if _, err := fmt.Sscanf(strings.Trim(string(b[148:156]), " \x00"), "%o", &want); err != nil {
		return false
	}
	var sum int64
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return sum == want
}

func (o *opener) tar(r io.Reader, prefix string, depth int) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if escapes(h.Name) {
			o.out.problem("path-traversal", prefix+h.Name, "archive member would be written outside the extraction directory")
		}
		p := prefix + cleanPath(h.Name)
		switch h.Typeflag {
		case tar.TypeReg, 0, tar.TypeGNUSparse:
			err = o.member(p, h.Mode&0o111 != 0, h.Size, tr, depth)
		case tar.TypeSymlink:
			err = o.link(p, h.Linkname)
		case tar.TypeLink:
			// Hard-link targets are relative to the archive root.
			if escapes(h.Linkname) {
				o.out.problem("link-escape", p, "hard link points outside the extraction directory")
			}
			err = o.count()
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			o.out.problem("special-file", p, "archive contains a device or FIFO")
		}
		if err != nil {
			return err
		}
	}
}

func (o *opener) zip(r *io.SectionReader, prefix string, depth int) error {
	zr, err := zip.NewReader(r, r.Size())
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if escapes(f.Name) {
			o.out.problem("path-traversal", prefix+f.Name, "archive member would be written outside the extraction directory")
		}
		p := prefix + cleanPath(f.Name)
		if seen[p] {
			// Tools disagree about which copy wins, so one can hide behind the other.
			o.out.problem("duplicate-member", p, "archive contains two members with the same path")
		}
		seen[p] = true
		if f.Flags&1 != 0 {
			o.out.Files++
			o.out.gap("encrypted", p, "encrypted archive member was not inspected")
			continue
		}
		rc, err := f.Open()
		if err != nil {
			o.out.Files++
			o.out.gap("unreadable", p, err.Error())
			continue
		}
		cr := &countReader{r: rc, o: o}
		if f.Mode()&fs.ModeSymlink != 0 {
			target, _ := io.ReadAll(io.LimitReader(cr, 4096))
			err = o.link(p, string(target))
		} else {
			err = o.member(p, f.Mode()&0o111 != 0, int64(f.UncompressedSize64), cr, depth)
		}
		rc.Close()
		if errors.Is(err, errLimit) {
			return err
		}
		if err != nil {
			o.out.gap("unreadable", p, err.Error())
		}
	}
	return nil
}

func (o *opener) count() error {
	o.out.Files++
	if o.out.Files > o.MaxFiles {
		return errLimit
	}
	return nil
}

func (o *opener) link(p, target string) error {
	if linkEscapes(p, target) {
		o.out.problem("link-escape", p, "symbolic link points outside the extraction directory")
	}
	o.out.Entries = append(o.out.Entries, Entry{Path: p, Link: target})
	o.out.Inspected++
	return o.count()
}

func (o *opener) member(p string, exec bool, size int64, r io.Reader, depth int) error {
	if err := o.count(); err != nil {
		return err
	}
	br := bufio.NewReaderSize(r, 8<<10)
	head, err := br.Peek(512)
	if err != nil && err != io.EOF {
		return err
	}
	f := Sniff(head)
	if f.IsArchive() {
		return o.nested(p, br, f, depth)
	}
	e := Entry{Path: p, Exec: exec, Size: size}
	if f == FmtNative {
		e.Binary, e.Exec = true, true
		n, err := io.Copy(io.Discard, br)
		e.Size = n
		o.out.Entries = append(o.out.Entries, e)
		return err
	}
	data, err := io.ReadAll(io.LimitReader(br, o.MaxFileSize))
	if err != nil {
		return err
	}
	rest, err := io.Copy(io.Discard, br)
	if err != nil {
		return err
	}
	e.Size = int64(len(data)) + rest
	// Interpreters run scripts that contain NUL bytes, so a script extension wins.
	e.Binary = !IsText(data) && !IsScript(p)
	switch {
	case e.Binary:
		// Kept as metadata only: text rules do not apply to it.
		o.out.Inspected++
	case o.retained+int64(len(data)) > o.MaxRetained:
		o.out.gap("retention-limit", p, "file skipped because the artifact holds too much text")
	default:
		e.Data = data
		o.retained += int64(len(data))
		o.out.Inspected++
		if rest > 0 {
			o.out.gap("truncated", p, fmt.Sprintf("only the first %d bytes were inspected", len(data)))
		}
	}
	o.out.Entries = append(o.out.Entries, e)
	return nil
}

func (o *opener) nested(p string, r io.Reader, f Format, depth int) error {
	if f == fmtOpaque || depth+1 > o.MaxDepth {
		o.out.gap("unsupported-container", p, "nested container was not inspected")
		_, err := io.Copy(io.Discard, r)
		return err
	}
	const maxNested = 256 << 20
	b, err := io.ReadAll(io.LimitReader(r, maxNested+1))
	if err != nil {
		return err
	}
	if len(b) > maxNested {
		o.out.gap("truncated", p, "nested archive is too large to inspect")
		_, err := io.Copy(io.Discard, r)
		return err
	}
	// Installers do not unpack nested archives, so one that is huge is a gap in
	// coverage rather than an attack on the installer. It gets its own budget.
	total := o.MaxUnpacked
	o.MaxUnpacked = min(total, o.unpacked+maxNested)
	err = o.open(io.NewSectionReader(bytes.NewReader(b), 0, int64(len(b))), p, p+"!/", depth+1)
	o.MaxUnpacked = total
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errLimit) && (o.unpacked > total || o.out.Files > o.MaxFiles):
		return err
	case errors.Is(err, errLimit):
		o.out.gap("truncated", p, "nested archive expands beyond the inspection limit")
	default:
		// Test fixtures often include deliberately broken archives.
		o.out.gap("unreadable", p, err.Error())
	}
	return nil
}

// countReader charges decompressed bytes against MaxUnpacked.
type countReader struct {
	r io.Reader
	o *opener
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.o.unpacked += int64(n)
	if c.o.unpacked > c.o.MaxUnpacked {
		return n, errLimit
	}
	return n, err
}

// IsScript reports whether p has the extension of an interpreted file.
func IsScript(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".js", ".cjs", ".mjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".py", ".pyw", ".pth",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua",
		".json", ".toml", ".md", ".mdc":
		return true
	}
	return false
}

// IsText reports whether b looks like text. UTF-16 is treated as binary.
func IsText(b []byte) bool {
	if len(b) > 8<<10 {
		b = b[:8<<10]
	}
	return bytes.IndexByte(b, 0) < 0
}

func cleanPath(p string) string {
	p = path.Clean("/" + strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimPrefix(p, "/")
	if len(p) > 1 && p[1] == ':' {
		p = p[:1] + "_" + p[2:] // a Windows drive
	}
	return p
}

func trimExt(name string, exts ...string) string {
	for _, e := range exts {
		if s, ok := strings.CutSuffix(name, e); ok {
			return s
		}
	}
	return name
}
