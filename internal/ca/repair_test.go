package ca

import (
	"os"
	"path/filepath"
	"testing"
)

// v0.1.4 could leave a key and a certificate that do not belong together.
func TestMismatchedPairIsReplaced(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	for _, d := range []string{a, b} {
		if _, err := Load(d); err != nil {
			t.Fatal(err)
		}
	}
	other, err := os.ReadFile(filepath.Join(b, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a, keyFile), other, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // replaced once, then kept
		if _, err := Load(a); err != nil {
			t.Fatal(err)
		}
	}
}
