package private

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMkdirAll(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	os.Mkdir(open, 0o755)
	if runtime.GOOS == "windows" { // as at the root of a drive; S-1-1-0 is everybody
		if out, err := exec.Command("icacls", open, "/grant", "*S-1-1-0:(OI)(CI)R").CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	dir := filepath.Join(open, "a", "mine")
	for range 2 { // the second time it is there
		if err := MkdirAll(dir); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if i, _ := os.Stat(dir); i.Mode().Perm() != 0o700 {
			t.Errorf("mode %v", i.Mode())
		}
		return
	}
	for p, want := range map[string]bool{open: true, dir: false, key: false} {
		// The rights as text, in which WD is everybody. Messages depend on the language.
		to := filepath.Join(t.TempDir(), "rights")
		if out, err := exec.Command("icacls", p, "/save", to).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		b, _ := os.ReadFile(to)
		text := strings.ReplaceAll(string(b), "\x00", "")
		if got := strings.Contains(text, ";;;WD)"); got != want || !strings.Contains(text, "D:") {
			t.Errorf("%s: everybody has a right: %v, want %v: %s", p, got, want, text)
		}
	}
	if b, err := os.ReadFile(key); err != nil || string(b) != "x" {
		t.Error("the owner cannot read it:", err)
	}
}
