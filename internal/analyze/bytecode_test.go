package analyze

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

// pyc is a compiled file with this header. Python would not run its body, but the
// names in real ones are plain text as well.
func pyc(flags, size int, names string) string {
	h := make([]byte, 16)
	copy(h, "\xa7\r\r\n")
	binary.LittleEndian.PutUint32(h[4:], uint32(flags))
	binary.LittleEndian.PutUint32(h[12:], uint32(size))
	return string(h) + "\xe3\x00\x00\x00\x00" + strings.ReplaceAll(names, " ", "\x00\xda\x07")
}

// pyc36 is one of Python 3.3 to 3.6, which has the time of the source and no flags.
func pyc36(when, size int, names string) string {
	h := binary.LittleEndian.AppendUint32([]byte("\x33\r\r\n"), uint32(when))
	h = binary.LittleEndian.AppendUint32(h, uint32(size))
	return string(h) + pyc(0, 0, names)[16:]
}

func TestCompiledPython(t *testing.T) {
	src := "import os\ndef f():\n    return os.getcwd()\n"
	n := len(src)
	for name, c := range map[string]struct {
		files  map[string]string
		rule   string
		closed int
	}{
		"never checked":         {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(1, 0, "os getcwd")}, "python.bytecode-unchecked", 1},
		"checked by hash":       {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(3, 0, "os getcwd")}, "", 1},
		"by hash, and more":     {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(3, 0, "os urlopen")}, "python.bytecode-differs", 1},
		"Python 3.6":            {map[string]string{"util.py": src, "__pycache__/util.cpython-36.pyc": pyc36(1_500_000_001, n, "os getcwd")}, "", 1},
		"Python 3.6, time 1":    {map[string]string{"util.py": src, "__pycache__/util.cpython-36.pyc": pyc36(1, n, "os getcwd")}, "", 1},
		"Python 3.6, and more":  {map[string]string{"util.py": src, "__pycache__/util.cpython-36.pyc": pyc36(1_500_000_001, n, "os urlopen")}, "python.bytecode-differs", 1},
		"Python 3.6, old":       {map[string]string{"util.py": src, "__pycache__/util.cpython-36.pyc": pyc36(1_500_000_001, n+1, "urlopen")}, "", 0},
		"an old pytest":         {map[string]string{"util.py": src, "__pycache__/util.cpython-38-pytest-5.4.3.pyc": "\x55\r\r\n" + pyc36(1_500_000_001, n, "os")[4:]}, "", 1},
		"no path before it":     {map[string]string{"eval.py": src, "__pycache__/eval.cpython-311.pyc": pyc(0, n, "os eval.py")}, "", 1},
		"not UTF-8":             {map[string]string{"\xff.py": src, "__pycache__/\xff.cpython-311.pyc": pyc(0, n, "os /a/\xff.py")}, "", 1},
		"too large":             {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os") + strings.Repeat("\x00\xff", 3<<20)}, "", 1},
		"too large, unchecked":  {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(1, 0, "os") + strings.Repeat("\x00\xff", 3<<20)}, "python.bytecode-unchecked", 1},
		"too large and old":     {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n+1, "os") + strings.Repeat("\x00\xff", 3<<20)}, "", 0},
		"optimised":             {map[string]string{"util.py": src, "__pycache__/util.cpython-311.opt-1.pyc": pyc(1, 0, "")}, "python.bytecode-unchecked", 1},
		"of a package":          {map[string]string{"p/__init__.py": src, "p/__pycache__/__init__.cpython-313.pyc": pyc(1, 0, "")}, "python.bytecode-unchecked", 1},
		"no source":             {map[string]string{"p/util.pyc": pyc(0, n, "os")}, "python.bytecode-only", 1},
		"same as the source":    {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os getcwd")}, "", 1},
		"in a folder":           {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os /a/importlib/util.py getcwd")}, "", 1},
		"a longer word":         {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os") + "\xda\x07requests\x02\x00\xda\x05ctypes"}, "", 1},
		"that very word":        {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os") + "\xda\x06ctypes"}, "python.bytecode-differs", 1},
		"a word, then a letter": {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os") + "\xda\x06systemr\x01"}, "python.bytecode-differs", 1},
		"beside its path":       {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "importlib /a/util.py")}, "python.bytecode-differs", 1},
		"more than the source":  {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n, "os environ urlopen")}, "python.bytecode-differs", 1},
		"old":                   {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": pyc(0, n+1, "os environ urlopen")}, "", 0},
		"cache of a lost file":  {map[string]string{"__pycache__/util.cpython-311.pyc": pyc(1, 0, "urlopen")}, "", 0},
		"beside its source":     {map[string]string{"util.py": src, "util.pyc": pyc(0, n, "urlopen")}, "", 0},
		"empty":                 {map[string]string{"util.py": src, "__pycache__/util.cpython-311.pyc": ""}, "", 0},
	} {
		files := map[string]string{}
		for p, s := range c.files {
			files["x-1.0/"+p] = s
		}
		for _, kind := range []artifact.Kind{artifact.PyPI, artifact.File} {
			r := Run(artifact.Ref{Kind: kind, Name: "x"}, archived(t, files))
			got := ""
			for _, f := range r.Findings {
				if strings.HasPrefix(f.Rule, "python.bytecode") {
					got = f.Rule
					if f.Severity != High {
						t.Errorf("%s: %v", name, f.Severity)
					}
				}
			}
			if got != c.rule || r.Coverage.Binaries != c.closed {
				t.Errorf("%s, %s: %q and %d not analysed, want %q and %d", name, kind, got, r.Coverage.Binaries, c.rule, c.closed)
			}
		}
	}
}

// An install command that names a compiled file does not make it a readable one.
func TestCompiledPythonThatACommandNames(t *testing.T) {
	src := "import os\n"
	c := archived(t, map[string]string{"package/package.json": `{"scripts":{"postinstall":"python3 __pycache__/util.cpython-311.pyc"}}`, "package/util.py": src,
		"package/__pycache__/util.cpython-311.pyc": pyc(0, len(src), "os")})
	for i := range c.Entries {
		c.Entries[i].Exec = true
	}
	r := Run(artifact.Ref{Kind: artifact.NPM, Name: "x"}, c)
	if want := []string{"package/__pycache__/util.cpython-311.pyc"}; r.Coverage.Binaries != 1 || !slices.Equal(r.Coverage.Compiled, want) {
		t.Errorf("%d not analysed, %q; want %q", r.Coverage.Binaries, r.Coverage.Compiled, want)
	}
}

// Neither many names in one compiled file nor many files for one source may take long.
func TestCompiledPythonTakesNoLonger(t *testing.T) {
	skipIfRace(t)
	src := strings.Repeat("# nothing\n", 400_000) + "socket"
	head := func(body string) string {
		return "\xa7\r\r\n\x00\x00\x00\x00\x00\x00\x00\x00" + string(binary.LittleEndian.AppendUint32(nil, uint32(len(src)))) + body
	}
	files := map[string]string{"x/a.py": src, "x/__pycache__/a.cpython-311.pyc": head(strings.Repeat("socket ", 500_000))}
	for i := range 20_000 {
		files[fmt.Sprintf("x/__pycache__/a.%d.pyc", i)] = head("socket")
	}
	c := archived(t, files)
	start := cpuTime()
	r := Run(artifact.Ref{Kind: artifact.PyPI, Name: "x"}, c)
	if d := cpuTime() - start; d > 30*time.Second || slices.Contains(rulesOf(r), "python.bytecode-differs") {
		t.Errorf("%v, %v", d, rulesOf(r))
	} else {
		t.Log(d)
	}
}
