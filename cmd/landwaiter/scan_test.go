package main

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

// A scan has to agree with the gateway about the hosts that the user listed.
func TestScanKnowsTheListedHosts(t *testing.T) {
	name := filepath.Join(t.TempDir(), "x-1.0.0.tgz")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	w := tar.NewWriter(z)
	body := `{"name":"x","version":"1.0.0","dependencies":{"a":"https://packages.example.com/a.tgz"}}`
	w.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(body))})
	io.WriteString(w, body)
	w.Close()
	z.Close()
	f.Close()
	for host, want := range map[string]policy.Verdict{"other.example.com": policy.Review, "packages.example.com": policy.Approved} {
		r, err := scanFile(name, artifact.NPM, host)
		if err != nil || r.Decision.Verdict != want {
			t.Errorf("%s: %v %v", host, r.Decision, err)
		}
	}
}

// A kind that does not exist must not pass as a scan without rules.
func TestScanRefusesUnknownKinds(t *testing.T) {
	t.Setenv("LANDWAITER_HOME", t.TempDir())
	name := filepath.Join(t.TempDir(), "x.crate")
	if err := os.WriteFile(name, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := scan([]string{"--kind", "crate", name}); code != 2 || err == nil {
		t.Errorf("got %d, %v", code, err)
	}
}
