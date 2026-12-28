package artifact

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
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
	inner    []Problem // of nested archives
	binaries int64     // retained of files that do not look like text
	unpacked int64
	extra    int64 // unpacked by more in nested archives
	inMore   bool
	over     bool   // extra is used up, so the artifact is refused
	whole    bool   // the artifact itself was kept as a text
	also     string // second name of the member
	odd      bool   // in a member that only some tools take for a file
}

const (
	maxBinary = 4 << 20   // a larger file that is not text is not retained
	mostText  = 256 << 20 // bytes that are unpacked again to look for text
)

// Variables, so that a test can reach them with little data.
var (
	maxNested int64 = 256 << 20 // bytes of a nested archive, and what it may unpack to
	mostExtra int64 = 1 << 30   // bytes that more unpacks in nested archives
)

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
	_, head := unpacked(r, size)
	f := Sniff(head)
	o.out.Opaque = o.out.Opaque || f == fmtOpaque || f == FmtNative
	o.out.Problems = append(o.out.Problems, o.inner...)
	o.out.resolveLinks(linkWork)
	// A shell passes over what it does not understand and runs the rest, such as a
	// comment in an archive.
	start := make([]byte, 512)
	n, _ := r.ReadAt(start, 0)
	named := IsScript(name) && !reServed.MatchString(name) || bytes.HasPrefix(start, []byte("#!"))
	if named && !o.whole && (Sniff(start[:n]) != FmtUnknown || isOldTar(start[:n]) || endsLikeZip(io.NewSectionReader(r, 0, size))) {
		if o.out.addText(io.NewSectionReader(r, 0, size), name, size, lim) {
			o.out.gap("truncated", name, "only a part of the text in the file was inspected")
		}
	}
	return o.out
}

// reServed are names that servers use for a page which sends any file, and names of
// data and documents. Nobody runs an archive that has one.
var reServed = regexp.MustCompile(`(?i)\.(?:php|json|toml|mdc?)$`)

// addText adds all text in a file as one entry, whatever the file is otherwise.
// It reports whether there was too much of it.
func (c *Contents) addText(r io.Reader, name string, size int64, lim Limits) bool {
	in := &io.LimitedReader{R: r, N: max(size, mostText) + 1}
	b, over, err := readable(in, lim.MaxFileSize)
	c.Files, c.Inspected = c.Files+1, c.Inspected+1
	c.Entries = append(c.Entries, Entry{Path: name, Size: size, Data: b, Raw: true, Aside: true})
	return over || err != nil || in.N <= 0
}

// readable returns the lines of r that have some text, with a question mark for
// what is not text. Shells ignore zero bytes. Compressed data has next to no
// lines with a piece of text that is long enough.
func readable(r io.Reader, limit int64) (text []byte, over bool, err error) {
	const enough, longest = 8, 1 << 20
	buf := make([]byte, 64<<10)
	start, run, found := 0, 0, false // of the line, and of the last piece in it
	for {
		n, err := r.Read(buf)
		for _, c := range buf[:n] {
			switch {
			case c == 0:
				continue
			case c == '\n' || c == '\r':
				if text = append(text, c); !found {
					text = text[:start]
				}
				start, run, found = len(text), 0, false
			case c >= ' ' && c < 0x7f || c == '\t':
				text = append(text, c)
				run++
				found = found || run >= enough
			default:
				if run == 1 {
					text = text[:len(text)-1]
				}
				if run = 0; len(text) > start && text[len(text)-1] != '?' {
					text = append(text, '?')
				}
			}
			if len(text)-start > longest && !found {
				text = text[:start]
				run = 0
			}
			if int64(len(text)) > limit {
				return text[:limit], true, nil
			}
		}
		if err != nil {
			if !found {
				text = text[:start]
			}
			if err == io.EOF {
				err = nil
			}
			return text, false, err
		}
	}
}

// gzipped is a gzip.Reader that accepts zeros after the data, as other tools do.
type gzipped struct {
	r   *bufio.Reader
	zr  *gzip.Reader
	err error // returned from then on
}

func gunzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, err
	}
	zr.Multistream(false)
	return &gzipped{r: br, zr: zr}, nil
}

func (g *gzipped) Read(b []byte) (n int, err error) {
	if g.err != nil {
		return 0, g.err
	}
	n, g.err = g.read(b)
	return n, g.err
}

func (g *gzipped) read(b []byte) (int, error) {
	for {
		n, err := g.zr.Read(b)
		if n > 0 && err == io.EOF {
			return n, nil // the next call returns the end again
		}
		if err != io.EOF {
			return n, err
		}
		if next, err := g.r.Peek(1); err != nil {
			return 0, err
		} else if next[0] == 0 {
			rest := &nonZero{}
			if _, err := io.Copy(rest, g.r); err != nil {
				return 0, err
			}
			if rest.found {
				return 0, gzip.ErrHeader
			}
			return 0, io.EOF
		}
		if err := g.zr.Reset(g.r); err != nil {
			return 0, err
		}
		g.zr.Multistream(false)
	}
}

// unpacked removes one layer of compression, if there is one, and returns the
// first bytes as well.
func unpacked(r io.ReaderAt, size int64) (io.Reader, []byte) {
	s := io.NewSectionReader(r, 0, size)
	head := make([]byte, 512)
	n, _ := s.ReadAt(head, 0)
	var in io.Reader = s
	switch Sniff(head[:n]) {
	case fmtGzip:
		if zr, err := gunzip(s); err == nil {
			in = zr
		}
	case fmtBzip2:
		in = bzip2.NewReader(s)
	}
	b := bufio.NewReader(in)
	h, _ := b.Peek(512)
	return b, h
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
func (c *Collector) Contents() *Contents {
	c.o.out.Problems, c.o.inner = append(c.o.out.Problems, c.o.inner...), nil
	c.o.out.resolveLinks(linkWork)
	return c.o.out
}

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

// PackageFormat reports whether r is a zip or a tar, which may be compressed. A
// single compressed file is neither.
func PackageFormat(r io.ReaderAt, size int64) (zip, tar bool) {
	head := make([]byte, 512)
	n, _ := r.ReadAt(head, 0)
	if Sniff(head[:n]) == fmtZip {
		return true, false
	}
	_, head = unpacked(r, size)
	return false, Sniff(head) == fmtTar || isOldTar(head)
}

func (o *opener) open(r *io.SectionReader, name, prefix string, depth int) error {
	head := make([]byte, 512)
	n, err := r.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return err
	}
	f := Sniff(head[:n])
	if depth == 0 && isOldTar(head[:n]) && f != fmtTar {
		if f == FmtUnknown {
			// Without its mark a tar looks like any other file.
			if err := o.plain(r, prefix+path.Base(name)); err != nil {
				return err
			}
			return o.tar(r, prefix, depth)
		}
		o.ambiguous(prefix+path.Base(name), "the file is a tar archive and something else at the same time")
	}
	switch f {
	case fmtGzip:
		read := gunzip
		if depth > 0 { // nobody has to read a nested one, and it is not worth a file more
			read = func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) }
		}
		zr, err := read(r)
		if err != nil {
			return err
		}
		return o.stream(zr, trimExt(name, ".gz", ".tgz", ".crate"), prefix, depth)
	case fmtBzip2:
		return o.stream(bzip2.NewReader(r), trimExt(name, ".bz2", ".tbz2"), prefix, depth)
	case fmtTar:
		return o.tar(r, prefix, depth)
	case fmtZip:
		return o.zip(r, 0, prefix, depth)
	case fmtOpaque:
		o.out.Files++
		o.out.gap("unsupported-container", prefix+path.Base(name), "container format is not supported, contents were not inspected")
		return nil
	}
	// The directory of a zip is at its end, so anything can come before it. Python
	// runs such a file if it contains a program.
	if depth == 0 && endsLikeZip(r) {
		start := int64(bytes.IndexByte(head[:n], '\n') + 1)
		if bytes.HasPrefix(head, []byte("#!")) && start > 0 && Sniff(head[start:n]) == fmtZip {
			if err := o.plain(r, prefix+path.Base(name)); err != nil {
				return err
			}
			return o.zip(r, start, prefix, depth)
		}
		o.out.Opaque = o.out.Opaque || !bytes.HasPrefix(head, []byte("#!")) || endsLikeProgram(r)
	}
	return o.member(prefix+path.Base(name), false, r.Size(), r, depth)
}

// plain keeps the whole artifact as the text that it also is, if it looks like one.
func (o *opener) plain(r *io.SectionReader, name string) error {
	data := make([]byte, min(r.Size(), o.MaxFileSize))
	if _, err := r.ReadAt(data, 0); err != nil && err != io.EOF {
		return err
	}
	if !IsText(data) && !IsScript(name) {
		return nil
	}
	o.keep(name, false, FmtUnknown, data, r.Size())
	e := &o.out.Entries[len(o.out.Entries)-1]
	e.Raw, e.Aside = true, true
	o.whole = !e.Partial
	return o.count()
}

func endsLikeZip(r *io.SectionReader) bool {
	tail, start, err := endOfZip(r)
	if err != nil {
		return false
	}
	is := func(at int64, sig string) bool {
		b := make([]byte, 4)
		_, err := r.ReadAt(b, at)
		return at >= 0 && (err == nil || err == io.EOF) && string(b) == sig
	}
	// Other data can contain the mark of an end record. A real one leads to a list.
	for i := 0; ; i++ {
		n := bytes.Index(tail[i:], []byte("PK\x05\x06"))
		if n < 0 {
			return false
		}
		i += n
		at, le := start+int64(i), binary.LittleEndian
		size, offset := int64(le.Uint32(tail[i+12:])), int64(le.Uint32(tail[i+16:]))
		if is(at-20, "PK\x06\x07") || is(at-76, "PK\x06\x06") || is(at-size, "PK\x01\x02") || is(offset, "PK\x01\x02") {
			return true
		}
	}
}

// endOfZip returns the part of a file in which Python 3.13 and later look for the end
// of a zip, and where it starts. Python may use an end record that is cut off, so
// there are zeros after it.
func endOfZip(r *io.SectionReader) (tail []byte, start int64, err error) {
	n := min(r.Size(), 76+22+1<<16)
	tail, start = make([]byte, n+22), r.Size()-n
	if _, err = r.ReadAt(tail[:n], start); err == io.EOF {
		err = nil
	}
	return tail, start, err
}

// endsLikeProgram reports whether Python would run the zip at the end of a script.
// Installers for conda end with a zip that is only one of the files they carry.
func endsLikeProgram(r *io.SectionReader) bool {
	tail, start, err := endOfZip(r)
	if err != nil {
		return true
	}
	// The list ends at the end record or, in the format for large files, at another
	// record 76 bytes before it. Python goes on for as long as it finds entries.
	first := r.Size()
	list := func(end int64, size uint64) {
		if size <= uint64(end) { // or Python refuses it
			first = min(first, end-int64(size))
		}
	}
	for i := 0; ; i++ {
		n := bytes.Index(tail[i:], []byte("PK\x05\x06"))
		if n < 0 {
			break
		}
		i += n
		list(start+int64(i), uint64(binary.LittleEndian.Uint32(tail[i+12:])))
		if i >= 76 && string(tail[i-76:i-72]) == "PK\x06\x06" {
			list(start+int64(i-76), binary.LittleEndian.Uint64(tail[i-36:]))
		}
	}
	if r.Size()-first > 64<<20 {
		return true // too large
	}
	names := make([]byte, r.Size()-first)
	if _, err := r.ReadAt(names, first); err != nil && err != io.EOF {
		return true
	}
	for i := 0; ; i++ { // Python runs it from the top folder only
		n := bytes.Index(names[i:], []byte("__main__"))
		if n < 0 {
			return false
		}
		if i += n; i < 46 || string(names[i-46:i-42]) != "PK\x01\x02" {
			continue
		}
		name := names[i:min(len(names), i+int(binary.LittleEndian.Uint16(names[i-18:])))]
		switch strings.TrimSuffix(string(name[:min(len(name), 30)]), "c") { // longer than any of these
		case "__main__.py", "__main__/__init__.py", "__main__/__main__.py":
			return true
		}
	}
}

// stream handles decompressed data, which is a tar or a single file.
func (o *opener) stream(r io.Reader, name, prefix string, depth int) error {
	br := bufio.NewReaderSize(&countReader{r: r, o: o}, 64<<10)
	head, _ := br.Peek(512)
	if Sniff(head) == fmtTar || isOldTar(head) && (depth == 0 || isPlainOldTar(head)) {
		return o.tar(br, prefix, depth)
	}
	return o.member(prefix+path.Base(name), false, -1, br, depth)
}

// isPlainOldTar is for nested archives, whose problems do not count for much. There a
// header without a name or with a signed checksum makes no archive.
func isPlainOldTar(b []byte) bool {
	var want int64
	_, err := fmt.Sscanf(strings.Trim(string(b[148:156]), " \x00"), "%o", &want)
	return err == nil && want == checksum(b) && b[0] != 0
}

// isOldTar recognises pre-POSIX tar headers, which carry no magic, by checksum.
func isOldTar(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	var want int64
	if _, err := fmt.Sscanf(strings.Trim(string(b[148:156]), " \x00"), "%o", &want); err != nil {
		return false
	}
	// Some old programs added the bytes up as signed numbers.
	signed := checksum(b)
	for i, c := range b[:512] {
		if c >= 0x80 && (i < 148 || i >= 156) {
			signed -= 256
		}
	}
	return checksum(b) == want || signed == want
}

func (o *opener) tar(r io.Reader, prefix string, depth int) error {
	raw := &headers{r: r}
	tr := tar.NewReader(raw)
	for {
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
		raw.start()
		h, err := tr.Next()
		raw.on = false
		if err == io.EOF {
			// Some tools read on after the end mark, and a zip can follow it.
			rest := &nonZero{}
			if err := o.more(depth, func() error { _, err := io.Copy(rest, r); return err }); err != nil {
				return err
			}
			if rest.found {
				o.ambiguous(prefix, "data follows the end of the tar archive")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if why := raw.check(h); why != "" {
			o.ambiguous(prefix+h.Name, why)
		}
		if escapes(h.Name) {
			o.out.problem("path-traversal", prefix+h.Name, "archive member would be written outside the extraction directory")
		}
		p := prefix + cleanPath(h.Name)
		switch h.Typeflag {
		case tar.TypeReg, 0, tar.TypeCont, tar.TypeGNUSparse:
			if h.Typeflag == tar.TypeCont {
				err = o.oddMember(p, h.Mode&0o111 != 0, h.Size, tr, depth)
			} else {
				err = o.member(p, h.Mode&0o111 != 0, h.Size, tr, depth)
			}
		case tar.TypeSymlink:
			err = o.link(p, h.Linkname)
		case tar.TypeLink:
			// Hard-link targets are relative to the archive root.
			if escapes(h.Linkname) {
				o.out.problem("link-escape", p, "hard link points outside the extraction directory")
			}
			o.out.Entries = append(o.out.Entries, Entry{Path: p, Link: "/" + prefix + cleanPath(h.Linkname), Aside: true})
			err = o.count()
		case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			o.out.problem("special-file", p, "archive contains a device or FIFO")
		case tar.TypeDir, tar.TypeXGlobalHeader:
		default:
			o.ambiguous(p, "a member has an unknown type")
		}
		if err != nil {
			return err
		}
	}
}

// headers keeps what tar.Reader.Next reads: the headers of one file.
type headers struct {
	r   io.Reader
	on  bool
	n   int64 // read in total
	pad int   // rest of the block before the first header
	buf []byte
}

// mostHeaders is enough for one file: a tar reader takes up to 1 MB for each of the
// headers that hold a long name, a long link or other properties.
const mostHeaders = 4 << 20

func (t *headers) start() {
	t.on, t.buf, t.pad = true, t.buf[:0], int(-t.n&511)
}

func (t *headers) Read(b []byte) (int, error) {
	n, err := t.r.Read(b)
	t.n += int64(n)
	if t.on && len(t.buf) <= mostHeaders { // there can be any number of them
		t.buf = append(t.buf, b[:n]...)
	}
	return n, err
}

// check looks for headers that tools read differently, so that one of them could
// see other files. It returns what is wrong, or nothing.
func (t *headers) check(h *tar.Header) string {
	if len(t.buf) > mostHeaders {
		return "a file has too many headers"
	}
	b := t.buf[min(t.pad, len(t.buf)):]
	var pax map[string]string
	var long byte // types of the GNU headers so far
	for {
		if len(b) < 512 {
			return "a header is incomplete"
		}
		// npm skips a header that it does not accept, and reads the content of the
		// file as headers.
		if sum, ok := octal(b[148:156]); !ok || sum != checksum(b) {
			return "a header has a checksum that some tools do not accept"
		}
		if b[0] == 0 && (len(b) > 512 || h.Name == "") {
			return "a header has no name"
		}
		numbers := [][]byte{b[100:108], b[108:116], b[116:124], b[124:136], b[136:148], b[329:337], b[337:345], b[476:488], b[488:500]}
		if string(b[257:265]) == "ustar\x0000" && b[475] != 0 {
			if string(b[508:512]) == "tar\x00" { // some tools read times here, npm more of the path
				return "a header has a path that some tools do not read in full"
			}
			numbers = numbers[:7] // the rest is the end of a long path, which can have any letters
		}
		for i, f := range numbers { // npm reads the first five in every format
			if f[0] >= 0x80 && (i < 5 || string(b[257:262]) == "ustar") && !wholeNumber(f) {
				return "a header has a number that some tools do not accept"
			}
		}
		typ := b[156]
		size, plain := octal(b[124:136])
		link := typ == tar.TypeLink || typ == tar.TypeSymlink
		if !link && b[157] != 0 || link && b[157] == 0 && (pax != nil || long != 0) && pax["linkpath"] == "" { // Go leaves it empty then
			return "a header names the target of a link in the wrong place"
		}
		if hidesLine(b[:100]) || hidesLine(b[157:257]) || hidesLine(b[345:500]) {
			return "a header has text after the end of a name"
		}
		// Only one of the types below may come before the header of the file.
		if len(b) == 512 {
			switch {
			case typ == tar.TypeXGlobalHeader:
				return "an extended header is empty"
			case pax["size"] != "" && (!plain || size != h.Size):
				return "two different sizes are given for a file"
			case (typ == tar.TypeReg || typ == 0) && (h.Typeflag == tar.TypeDir || strings.HasSuffix(h.Name, "/")) && (size != 0 || !plain):
				return "a folder has content"
			case typ >= tar.TypeLink && typ <= tar.TypeFifo && (size != 0 || !plain):
				return "a link or folder has content"
			case !plain && b[124] != 0x80: // the mark of a large number
				return "the size of a file is given in a form that some tools do not know"
			case b[345] != 0 && string(b[257:265]) != "ustar\x0000":
				return "a folder is given in a place that some tools ignore"
			case typ == tar.TypeGNUSparse:
				return "a sparse file is stored in a form that some tools do not know"
			}
			return ""
		}
		if !plain || size > int64(len(b)-512) {
			return "a header is incomplete"
		}
		if size == 0 {
			return "an extended header is empty"
		}
		body := b[512 : 512+size]
		b = b[min(512+(size+511)&^511, int64(len(b))):]
		switch typ {
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			if pax != nil || long != 0 {
				return "headers of different kinds follow each other"
			}
			var why string
			if pax, why = paxRecords(body); why != "" {
				return why
			}
			if typ == tar.TypeXGlobalHeader {
				if pax["path"]+pax["linkpath"]+pax["size"] != "" {
					return "a name or size is given for all files"
				}
				if len(b) == 0 {
					return ""
				}
				return "headers of different kinds follow each other"
			}
		case tar.TypeGNULongName, tar.TypeGNULongLink:
			if pax != nil || long&(typ-'J') != 0 { // 1 and 2
				return "headers of different kinds follow each other"
			}
			long |= typ - 'J'
			if name := bytes.TrimRight(body, "\x00"); len(name) == 0 || bytes.IndexByte(name, 0) >= 0 {
				return "a header has text after the end of a name"
			}
		default:
			return "headers of different kinds follow each other"
		}
	}
}

// hidesLine reports whether there is a second line after the end of a name. npm
// takes that for a part of it.
func hidesLine(b []byte) bool {
	_, rest, _ := bytes.Cut(b, []byte{0})
	return bytes.ContainsAny(rest, "\n\r\u2028\u2029")
}

// wholeNumber reports whether a number that is not stored as text is one that
// JavaScript can hold.
func wholeNumber(f []byte) bool {
	sign := byte(0)
	if f[0] == 0xff {
		sign = 0xff
	} else if f[0] != 0x80 {
		return false
	}
	return !slices.ContainsFunc(f[1:len(f)-6], func(c byte) bool { return c != sign })
}

// octal reads a number the way all tools do. A field without one is zero.
func octal(b []byte) (int64, bool) {
	s, _, _ := strings.Cut(string(b), "\x00")
	if s = strings.Trim(s, " "); s == "" {
		return 0, len(bytes.Trim(b, " \x00")) == 0
	}
	n, err := strconv.ParseInt(s, 8, 64)
	return n, err == nil && n >= 0
}

func checksum(b []byte) (sum int64) {
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += int64(c)
	}
	return sum
}

// paxRecords reads the records of an extended header, and refuses the ones that
// look different to a tool that goes by lines or by the first of two values.
func paxRecords(b []byte) (map[string]string, string) {
	out := map[string]string{}
	for len(b) > 0 {
		num, _, ok := bytes.Cut(b, []byte(" "))
		n, err := strconv.Atoi(string(num))
		if !ok || err != nil || strconv.Itoa(n) != string(num) || n <= len(num)+1 || n > len(b) || b[n-1] != '\n' {
			return out, "an extended header cannot be read"
		}
		k, v, _ := strings.Cut(string(b[len(num)+1:n-1]), "=")
		if old, ok := out[k]; ok && old != v {
			return out, "an extended header gives two values for the same thing"
		}
		if v == "" && (k == "path" || k == "linkpath" || k == "size") {
			return out, "an extended header has an empty name or size"
		}
		if strings.HasPrefix(k, "GNU.sparse.") {
			return out, "a sparse file is stored in a form that some tools do not know"
		}
		for i, line := range strings.Split(v, "\n") {
			num, _, _ := strings.Cut(line, " ")
			if m, err := strconv.Atoi(num); i > 0 && err == nil && m == len(line)+1 {
				return out, "an extended header hides another record"
			}
		}
		out[k] = v
		b = b[n:]
	}
	return out, ""
}

type nonZero struct{ found bool }

func (z *nonZero) Write(b []byte) (int, error) {
	z.found = z.found || len(bytes.Trim(b, "\x00")) > 0
	return len(b), nil
}

func (o *opener) ambiguous(p, detail string) { o.out.problem("ambiguous-archive", p, detail) }

// sameMember compares the local header h of a zip member with the directory.
func sameMember(h, extra []byte, f *zip.File) string {
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	const matters = 1 | 8 | 1<<11 // encrypted, sizes follow, name is UTF-8
	if u16(h[6:])&matters != f.Flags&matters || u16(h[8:]) != f.Method {
		return "a member is described in two ways"
	}
	if f.Flags&8 == 0 {
		long := []byte(nil)
		for x := extra; len(x) >= 4 && int(u16(x[2:])) <= len(x)-4; x = x[4+int(u16(x[2:])):] {
			if u16(x) == 1 {
				long = x[4 : 4+int(u16(x[2:]))]
			}
		}
		same := func(local uint32, listed uint64) bool {
			if local == 1<<32-1 && len(long) >= 8 {
				n := binary.LittleEndian.Uint64(long)
				long = long[8:]
				return n == listed
			}
			return uint64(local) == listed
		}
		if u32(h[14:]) != f.CRC32 || !same(u32(h[22:]), f.UncompressedSize64) || !same(u32(h[18:]), f.CompressedSize64) {
			return "a member is described in two ways"
		}
	}
	name, ok := unicodeName(extra, f.Extra)
	listed, _ := unicodeName(f.Extra)
	if !ok || name != "" && name != f.Name && (name != listed || f.Flags&(1<<11) != 0 || strings.HasSuffix(name, "/") != strings.HasSuffix(f.Name, "/")) {
		return "a member has a second name"
	}
	return ""
}

// unicodeName returns the second name of a zip member, for tools that do not know the
// character set of the first one, or "". It reports whether there is only one.
func unicodeName(extra ...[]byte) (name string, ok bool) {
	for _, x := range extra {
		found := false
		for len(x) >= 4 {
			n := 4 + int(binary.LittleEndian.Uint16(x[2:]))
			if n > len(x) {
				break
			}
			if binary.LittleEndian.Uint16(x) == 0x7075 {
				if n < 10 || found || name != "" && name != string(x[9:n]) || !utf8.Valid(x[9:n]) || bytes.IndexByte(x[9:n], 0) >= 0 {
					return "", false
				}
				name, found = string(x[9:n]), true
			}
			x = x[n:]
		}
	}
	return name, true
}

// descriptor returns the length of the record after a member that repeats its
// checksum and sizes, or 0. For an empty member the short form is also the start of
// the long one, so what follows decides.
func descriptor(b []byte, f *zip.File) (first int64) {
	le := binary.LittleEndian
	fits := func(n int64) bool {
		if first == 0 {
			first = n
		}
		return string(b[n:n+2]) == "PK"
	}
	for _, sig := range []string{"PK\x07\x08", ""} {
		r, ok := bytes.CutPrefix(b, []byte(sig))
		if !ok || le.Uint32(r) != f.CRC32 {
			continue
		}
		n := int64(len(sig))
		if uint64(le.Uint32(r[4:])) == f.CompressedSize64 && uint64(le.Uint32(r[8:])) == f.UncompressedSize64 && fits(n+12) {
			return n + 12
		}
		if le.Uint64(r[4:]) == f.CompressedSize64 && le.Uint64(r[12:]) == f.UncompressedSize64 && fits(n+20) {
			return n + 20
		}
	}
	return first
}

// zipLayout checks that nothing in a zip is left over: the files in the order of
// their local headers, then the directory that lists the same files, then its end
// record. Readers that start at either end then see the same files.
func zipLayout(r io.ReaderAt, base, size int64, zr *zip.Reader) error {
	pos := base
	at := func(n int) []byte {
		b := make([]byte, n)
		if _, err := r.ReadAt(b, pos); err != nil {
			return make([]byte, n)
		}
		return b
	}
	u16 := func(b []byte) int64 { return int64(binary.LittleEndian.Uint16(b)) }
	is := func(b []byte, sig string) bool { return string(b[:4]) == sig }
	byOffset := make(map[int64]*zip.File, len(zr.File))
	for _, f := range zr.File {
		off, err := f.DataOffset()
		if err != nil {
			return err
		}
		if byOffset[off] != nil {
			return errors.New("two members share their data")
		}
		byOffset[off] = f
	}
	for range zr.File {
		h := at(30)
		if !is(h, "PK\x03\x04") {
			return errors.New("there is data between the members")
		}
		n := u16(h[26:])
		pos += 30
		name := string(at(int(n)))
		pos += n
		extra := at(int(u16(h[28:])))
		pos += int64(len(extra))
		f := byOffset[pos]
		if f == nil || f.Name != name || strings.ContainsRune(name, 0) {
			return errors.New("the directory does not list the member at this place")
		}
		if int64(f.CompressedSize64) < 0 || int64(f.CompressedSize64) > size-pos {
			return errors.New("a member is larger than the file")
		}
		if why := sameMember(h, extra, f); why != "" {
			return errors.New(why)
		}
		pos += int64(f.CompressedSize64)
		if f.Flags&8 != 0 { // the sizes follow, in one of four forms
			n := descriptor(at(26), f)
			if n == 0 {
				return errors.New("there is data between the members")
			}
			pos += n
		}
	}
	// Signed Android packages keep the signature before the directory, after zeros
	// up to a full page.
	if n := -pos & 4095; pos+n < size && len(bytes.Trim(at(int(n)), "\x00")) == 0 {
		start := pos
		if pos += n; is(at(4), "PK\x01\x02") {
			pos = start // only a signature may be padded
		}
	}
	if b := at(8); !is(b, "PK\x01\x02") && !is(b, "PK\x05\x06") {
		start, n := pos, int64(binary.LittleEndian.Uint64(b))
		if n < 24 || n > size-start-8 || b[0] == 'P' && b[1] == 'K' {
			return errors.New("there is data before the directory")
		}
		pos = start + 8 + n - 24
		if end := at(24); int64(binary.LittleEndian.Uint64(end)) != n || string(end[8:]) != "APK Sig Block 42" {
			return errors.New("there is data before the directory")
		}
		pos = start + 8 + n
	}
	first := pos
	for range zr.File {
		h := at(46)
		if !is(h, "PK\x01\x02") {
			return errors.New("there is data before the directory")
		}
		pos += 46 + u16(h[28:]) + u16(h[30:]) + u16(h[32:])
	}
	// Both end records have to describe this directory. Readers differ in which
	// one they use.
	le, length, count := binary.LittleEndian, pos-first, uint64(len(zr.File))
	big, record := false, int64(-1)
	if h := at(56); is(h, "PK\x06\x06") {
		end := pos
		n := le.Uint64(h[4:])
		if n < 44 || n > 1<<16 || le.Uint64(h[24:]) != count || le.Uint64(h[32:]) != count || le.Uint64(h[40:]) != uint64(length) || le.Uint64(h[48:]) != uint64(first) {
			return errors.New("the end record describes another directory")
		}
		pos += 12 + int64(n)
		if l := at(20); !is(l, "PK\x06\x07") || le.Uint64(l[8:]) != uint64(end) {
			return errors.New("the end record describes another directory")
		}
		pos += 20
		big, record = true, end
	}
	if pos -= 76; pos >= base && pos != record && is(at(4), "PK\x06\x06") { // Python only looks here
		return errors.New("the directory contains a second end record")
	}
	pos += 76
	h := at(22)
	fits := func(got, want, max uint64) bool { return got == want || big && got == max }
	// bsdtar fills the last block with zeros when it writes to a pipe.
	n := u16(h[20:])
	if rest := size - pos - 22 - n; n == 0 && rest > 0 && rest < 1<<16 {
		b := make([]byte, rest)
		if _, err := r.ReadAt(b, pos+22); (err == nil || err == io.EOF) && len(bytes.Trim(b, "\x00")) == 0 {
			size -= rest
		}
	}
	if !is(h, "PK\x05\x06") || pos+22+n != size {
		return errors.New("there is data around the end record")
	} else if !fits(uint64(u16(h[8:])), count, 1<<16-1) || !fits(uint64(u16(h[10:])), count, 1<<16-1) ||
		!fits(uint64(le.Uint32(h[12:])), uint64(length), 1<<32-1) || !fits(uint64(le.Uint32(h[16:])), uint64(first), 1<<32-1) && !fits(uint64(le.Uint32(h[16:])), uint64(first-base), 1<<32-1) {
		return errors.New("the end record describes another directory")
	} else if pos += 22; bytes.Contains(at(int(n)), []byte("PK\x05\x06")) {
		return errors.New("the comment contains a second end record")
	}
	return nil
}

// zip opens a zip that begins at start, after the line that names its interpreter.
func (o *opener) zip(r *io.SectionReader, start int64, prefix string, depth int) error {
	zr, err := zip.NewReader(r, r.Size())
	if err != nil {
		return err
	}
	if err := zipLayout(r, start, r.Size(), zr); err != nil {
		o.ambiguous(prefix, err.Error())
	}
	seen := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		// Only the name decides for pip, whatever the attributes say.
		if strings.HasSuffix(f.Name, "/") {
			if f.UncompressedSize64 != 0 {
				o.ambiguous(prefix+f.Name, "a folder has content")
			}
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
		// Some tools use the second name, so the file is inspected under both.
		also := ""
		if name, _ := unicodeName(f.Extra); name != "" && prefix+cleanPath(name) != p {
			if escapes(name) {
				o.out.problem("path-traversal", prefix+name, "archive member would be written outside the extraction directory")
			}
			also = prefix + cleanPath(name)
			if seen[also] {
				o.out.problem("duplicate-member", also, "archive contains two members with the same path")
			}
			seen[also] = true
		}
		first := len(o.out.Entries)
		if f.Flags&1 != 0 {
			o.out.Files++
			o.out.gap("encrypted", p, "encrypted archive member was not inspected")
			continue
		}
		rc, err := f.Open()
		if err != nil {
			o.out.Files++
			o.out.gap("unreadable", p, err.Error())
			// pip reads bzip2, LZMA and Zstandard.
			o.out.Failed = o.out.Failed || depth == 0 && (!errors.Is(err, zip.ErrAlgorithm) || f.Method == 12 || f.Method == 14 || f.Method == 93)
			continue
		}
		cr := &countReader{r: rc, o: o}
		o.also = also
		if f.Mode()&fs.ModeSymlink != 0 {
			target, limit := io.ReadAll(io.LimitReader(cr, 4096))
			if n, _ := io.ReadFull(rc, make([]byte, 1)); n > 0 {
				o.ambiguous(p, "a link has content")
			}
			err = o.link(p, string(target))
			// pip writes a normal file with the target as its content.
			o.out.Entries[len(o.out.Entries)-1].Data = target
			// v0.1.8 went on, and could still see files that were already unpacked.
			if err == nil && o.inMore && errors.Is(limit, errLimit) {
				err = limit
			}
		} else {
			if f.Mode().IsDir() {
				// v0.1.8 did not unpack it.
				err = o.more(depth, func() error {
					return o.oddMember(p, f.Mode()&0o111 != 0, int64(f.UncompressedSize64), cr, depth)
				})
			} else {
				err = o.member(p, f.Mode()&0o111 != 0, int64(f.UncompressedSize64), cr, depth)
			}
		}
		rc.Close()
		o.also = ""
		if es := o.out.Entries; also != "" && len(es) > first {
			// For most rules the name matters. The content is shared.
			e := es[first]
			e.Path, e.Plain, e.Aside = also, false, true
			e.Binary = e.Binary && !IsScript(also)
			if e.Link != "" && linkEscapes(also, e.Link) {
				o.out.problem("link-escape", also, "symbolic link points outside the extraction directory")
			}
			o.out.Entries = append(es, e)
		}
		if errors.Is(err, errLimit) {
			return err
		}
		if err != nil {
			o.out.gap("unreadable", p, err.Error())
			o.out.Failed = o.out.Failed || depth == 0 // others may not check the sum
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
		return o.nested(p, exec, br, f, depth)
	}
	read := readAll
	if f == FmtNative || o.odd {
		read = readStart
	}
	data, rest, err := read(br, o.MaxFileSize)
	if err != nil {
		return err
	}
	o.keep(p, exec || f == FmtNative, f, data, int64(len(data))+rest)
	return nil
}

// readAll returns up to limit bytes of r, and how many follow.
func readAll(r io.Reader, limit int64) ([]byte, int64, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, 0, err
	}
	rest, err := io.Copy(io.Discard, r)
	return b, rest, err
}

// readStart does the same in the small steps of io.Discard. v0.1.8 read programs like
// that, and the last step before the end of a budget decides which files are seen.
func readStart(r io.Reader, limit int64) ([]byte, int64, error) {
	s := start{limit: limit}
	n, err := io.Copy(&s, r)
	return s.b, n - int64(len(s.b)), err
}

type start struct {
	b     []byte
	limit int64
}

func (s *start) Write(b []byte) (int, error) {
	s.b = append(s.b, b[:min(int64(len(b)), s.limit-int64(len(s.b)))]...)
	return len(b), nil
}

func (s *start) ReadFrom(r io.Reader) (n int64, err error) {
	for b := make([]byte, 8<<10); err == nil; {
		var m int
		m, err = r.Read(b)
		s.Write(b[:m])
		n += int64(m)
	}
	if err == io.EOF {
		err = nil
	}
	return n, err
}

// PycHeader is the length of the header of a compiled Python file. It is always kept,
// because it says whether Python would run the file.
const PycHeader = 16

// keep records a file. data is its content, or the start of it. What does not look
// like text has a budget of its own, so that it cannot displace what does.
func (o *opener) keep(p string, exec bool, f Format, data []byte, size int64) {
	e := Entry{Path: p, Exec: exec, Size: size}
	// Interpreters run scripts that contain NUL bytes, so a script extension wins.
	e.NotText = !IsText(data)
	e.Binary = !IsScript(p) && !bytes.HasPrefix(data, []byte("#!")) && (f == FmtNative || !IsText(data))
	text := !o.odd && f == FmtUnknown && (IsText(data) || IsScript(p) && path.Base(p) != "build.rs")
	switch {
	case e.Binary, !text:
		script := !e.Binary || IsScript(o.also)
		if n := int64(len(data)); (size <= maxBinary || script) && o.binaries+n <= o.MaxRetained/4 {
			e.Data = bytes.Clone(data)
			e.Partial = n < size
			o.binaries += n
		} else if strings.HasSuffix(p, ".pyc") {
			e.Data, e.Partial = bytes.Clone(data[:min(len(data), PycHeader)]), true
		}
		if script && (e.Data == nil || e.Partial) {
			o.out.gap("truncated", p, "only a part of the file was inspected as text")
		}
		o.out.Inspected++
	case o.retained+int64(len(data)) > o.MaxRetained:
		o.out.gap("retention-limit", p, "file skipped because the artifact holds too much text")
	default:
		e.Data, e.Plain = data, true
		o.retained += int64(len(data))
		o.out.Inspected++
		if size > int64(len(data)) {
			e.Partial = true
			o.out.gap("truncated", p, fmt.Sprintf("only the first %d bytes were inspected", len(data)))
		}
	}
	o.out.Entries = append(o.out.Entries, e)
}

// oddMember keeps a member that only some tools take for a file, and what is in it.
func (o *opener) oddMember(p string, exec bool, size int64, r io.Reader, depth int) error {
	from, was := len(o.out.Entries), o.odd
	o.odd = true
	err := o.member(p, exec, size, r, depth)
	o.odd = was
	for i := range o.out.Entries[from:] {
		o.out.Entries[from+i].Aside = true
	}
	return err
}

// more reads what not all tools read. In a nested archive it has a budget of its own,
// because the end of the other one hides the files that follow.
func (o *opener) more(depth int, read func() error) error {
	if depth == 0 || o.inMore {
		return read()
	}
	unpacked, most := o.unpacked, o.MaxUnpacked
	o.unpacked, o.MaxUnpacked, o.inMore = o.extra, mostExtra, true
	err := read()
	o.extra, o.unpacked, o.MaxUnpacked, o.inMore = o.unpacked, unpacked, most, false
	if o.extra > mostExtra {
		o.over, err = true, errLimit // also if the reader did not mind
	}
	return err
}

func (o *opener) nested(p string, exec bool, r io.Reader, f Format, depth int) error {
	limit := maxNested + 1
	unknown := f == fmtOpaque || depth+1 > o.MaxDepth
	if unknown {
		limit = o.MaxFileSize
	}
	read := readStart
	if !unknown && !o.odd {
		read = readAll
	}
	b, rest, err := read(r, limit)
	if err != nil {
		return err
	}
	// It can be something else that only starts like an archive.
	o.keep(p, exec, f, b[:min(int64(len(b)), o.MaxFileSize)], int64(len(b))+rest)
	o.out.Entries[len(o.out.Entries)-1].Aside = true
	if unknown {
		o.out.gap("unsupported-container", p, "nested container was not inspected")
		return nil
	}
	if int64(len(b)) > maxNested {
		o.out.gap("truncated", p, "nested archive is too large to inspect")
		return nil
	}
	// Installers do not unpack nested archives, so one that is huge is a gap in
	// coverage rather than an attack on the installer. It gets its own budget.
	entries, problems, past := len(o.out.Entries), o.out.Problems, false
	o.out.Problems = nil
	inside := func() error {
		total := o.MaxUnpacked
		o.MaxUnpacked = min(total, o.unpacked+maxNested)
		err := o.open(io.NewSectionReader(bytes.NewReader(b), 0, int64(len(b))), p, p+"!/", depth+1)
		o.MaxUnpacked, past = total, o.unpacked > total
		return err
	}
	if o.odd {
		err = o.more(depth+1, inside) // v0.1.8 did not open it
	} else {
		err = inside()
	}
	for i := range o.out.Entries[entries:] {
		o.out.Entries[entries+i].Nested = true
	}
	for i := range o.out.Problems {
		o.out.Problems[i].Nested = true
	}
	for _, p := range o.out.Problems {
		o.inner = note(o.inner, p)
	}
	o.out.Problems = problems
	if o.over {
		return errLimit
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errLimit) && (past || o.out.Files > o.MaxFiles):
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
	if path.Base(p) == "build.rs" {
		return true
	}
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
