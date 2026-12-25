package ca

import (
	"crypto/x509"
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
	if _, err := Load(a); err == nil {
		t.Fatal("a command replaced the pair behind the back of the gateway")
	}
	fixed, err := Repair(a)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := fixed.Leaf("registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	again, err := Load(a)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(again.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "registry.npmjs.org"}); err != nil {
		t.Fatal(err)
	}
}
