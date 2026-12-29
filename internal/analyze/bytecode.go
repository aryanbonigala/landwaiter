package analyze

import (
	"bytes"
	"encoding/binary"
	"path"
	"slices"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// Python runs a compiled file in __pycache__ instead of the source next to it, if
// its header fits the source. The header is only a claim: whoever makes the file can
// write what they like there. So a clean source says nothing about what runs.

// sensitive are names that compiled code needs, in plain text, to reach the network,
// other programs, the environment or hidden code. The words are too short to be found
// inside of others.
var (
	sensitive      = strings.Fields("urllib urlopen urlretrieve requests httpx aiohttp http.client HTTPSConnection http:// https:// socket subprocess popen Popen execv spawn environ getenv ctypes marshal b64decode b85decode unhexlify fromhex decompress __import__ importlib .ssh .aws id_rsa keyring")
	sensitiveWords = strings.Fields("system exec eval")
)

// bytecode judges compiled Python files. They are not decompiled, so all that Python
// would run count as not analysed. It returns those.
func (a *analysis) bytecode() (closed []*artifact.Entry) {
	if a.simple {
		return nil
	}
	notAnalysed := func(e *artifact.Entry) { closed = append(closed, e) }
	// Which names each source lacks. There can be many compiled files for one of them.
	missing := map[*artifact.Entry]map[string]bool{}
	for i := range a.c.Entries {
		e := &a.c.Entries[i]
		if !strings.HasSuffix(e.Path, ".pyc") || e.Link != "" || e.Nested || e.Aside {
			continue
		}
		dir, name := path.Split(e.Path)
		add := func(rule, title string) {
			notAnalysed(e)
			a.add(Finding{Rule: rule, Title: title, Category: "obfuscation", Severity: High, Confidence: Structural, Basis: "observed",
				Path: e.Path, Fix: "Install a version that has only the source."})
		}
		if path.Base(dir) != "__pycache__" {
			if a.files[strings.TrimSuffix(e.Path, "c")] == nil && !a.inert(e.Path) {
				add("python.bytecode-only", "compiled Python code comes without its source, so nobody can read what it does")
			}
			continue // otherwise Python takes the source
		}
		mod, _, _ := strings.Cut(name, ".")
		src := a.files[path.Join(path.Dir(path.Clean(dir)), mod+".py")]
		if src == nil {
			continue // Python does not use it
		}
		if len(e.Data) < artifact.PycHeader {
			continue // too short to be used
		}
		switch flags, size := pycHeader(e.Data); {
		case flags == 1:
			add("python.bytecode-unchecked", "compiled Python code runs instead of the source next to it, and Python does not notice if they differ")
		case flags&1 == 0 && int64(size) != src.Size:
			// made from another source, so Python compiles again
		case differs(e, src, missing):
			add("python.bytecode-differs", "compiled Python code uses names that are not in the source next to it, and runs instead of it")
		default:
			notAnalysed(e)
		}
	}
	return closed
}

// pycHeader returns how Python checks a compiled file (0 by size and time of the source,
// 1 not at all, 3 by its hash) and the size of the source.
func pycHeader(h []byte) (flags, size uint32) {
	// Up to Python 3.6 there are no flags, and the time takes their place. Old versions
	// of pytest write that for a newer Python as well. A real flag is at most 3.
	magic := binary.LittleEndian.Uint16(h)
	if flags = binary.LittleEndian.Uint32(h[4:]); flags > 3 || magic >= 3000 && magic < 3390 {
		return 0, binary.LittleEndian.Uint32(h[8:])
	}
	return flags, binary.LittleEndian.Uint32(h[12:])
}

// differs reports whether compiled code has a sensitive name that its source lacks.
func differs(e, src *artifact.Entry, missing map[*artifact.Entry]map[string]bool) bool {
	if src.Data == nil || src.Partial {
		return false // what it lacks is not known
	}
	code := withoutPath(e.Data, []byte(path.Base(src.Path)))
	foreign := missing[src]
	if foreign == nil {
		foreign = map[string]bool{}
		for _, name := range slices.Concat(sensitive, sensitiveWords) {
			foreign[name] = !bytes.Contains(src.Data, []byte(name))
		}
		missing[src] = foreign
	}
	for name, is := range foreign {
		if is && uses(code, name) {
			return true
		}
	}
	return false
}

// withoutPath leaves out the path of the source, which is in the compiled file too, and
// whose folders can have a name like those that differs looks for.
func withoutPath(code, base []byte) []byte {
	var out []byte
	for {
		i := bytes.Index(code, base)
		if i < 0 {
			return append(out, code...)
		}
		from := i
		if i > 0 && (code[i-1] == '/' || code[i-1] == '\\') {
			for from > 0 && (isWord(code[from-1]) || bytes.IndexByte([]byte(" \t\r\n.:@+~/\\-"), code[from-1]) >= 0) {
				from--
			}
		}
		out = append(append(out, code[:from]...), 0)
		code = code[i+len(base):]
	}
}

// uses reports whether compiled code contains a name.
func uses(code []byte, name string) bool {
	whole := slices.Contains(sensitiveWords, name)
	for at := 0; ; at += len(name) {
		i := bytes.Index(code[at:], []byte(name))
		if i < 0 {
			return false
		}
		at += i
		end := at + len(name)
		// A name follows its length, and the next object can begin with an s. So the
		// variable request looks like requests.
		if at > 0 && name[len(name)-1] == 's' && int(code[at-1]) == len(name)-1 {
			continue
		}
		exact := at > 0 && int(code[at-1]) == len(name) // what follows is the next object
		if whole && !exact && (at > 0 && isWord(code[at-1]) || end < len(code) && isWord(code[end])) {
			continue
		}
		return true
	}
}

func isWord(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'z'
}
