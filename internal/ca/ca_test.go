package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestKeyFileModeAndReloadKeepsCA(t *testing.T) {
	dir := t.TempDir()
	a, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("ca-key.pem mode %o, want 0600", st.Mode().Perm())
	}
	first := append([]byte(nil), a.cert.Raw...)

	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.cert.Raw, first) {
		t.Fatal("reload replaced the CA")
	}
}

func TestLeafVerifiesForItsHostOnly(t *testing.T) {
	a, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pemBytes, err := os.ReadFile(a.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if !roots.AppendCertsFromPEM(pemBytes) {
		t.Fatal("CA PEM did not parse")
	}

	leaf, err := a.Leaf("registry.npmjs.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "registry.npmjs.org", Roots: roots}); err != nil {
		t.Fatalf("leaf did not verify for its host: %v", err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "evil.example", Roots: roots}); err == nil {
		t.Fatal("leaf verified for a different host")
	}

	ipLeaf, err := a.Leaf("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ipLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "127.0.0.1", Roots: roots}); err != nil {
		t.Fatalf("IP leaf did not verify: %v", err)
	}
	if _, err := ipLeaf.Leaf.Verify(x509.VerifyOptions{DNSName: "registry.npmjs.org", Roots: roots}); err == nil {
		t.Fatal("IP leaf verified for a DNS name")
	}
}

func TestCorruptKeyMaterialIsErrorOrSafeRegen(t *testing.T) {
	for _, tc := range []struct {
		name, file, body string
		mode             os.FileMode
	}{
		{"corrupt key", keyFile, "not a private key", 0o600},
		{"truncated cert", certFile, "-----BEGIN CERTIFICATE-----\ntruncated", 0o644},
		{"mismatched key", keyFile, "", 0o600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			a, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			body := []byte(tc.body)
			if tc.name == "mismatched key" {
				other, err := Load(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				body, err = os.ReadFile(filepath.Join(other.dir, keyFile))
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, tc.file), body, tc.mode); err != nil {
				t.Fatal(err)
			}
			b, err := Load(dir)
			if err != nil {
				return
			}
			leaf, lerr := b.Leaf("example.com")
			if lerr != nil {
				t.Fatalf("Load succeeded but cannot mint a leaf: %v", lerr)
			}
			roots := x509.NewCertPool()
			roots.AddCert(b.cert)
			if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: roots}); err != nil {
				t.Fatalf("regenerated CA is unusable: %v", err)
			}
			if bytes.Equal(b.cert.Raw, a.cert.Raw) && tc.name != "mismatched key" {
				t.Fatal("corrupt material loaded as the original CA")
			}
		})
	}
}

func TestBundleContainsCA(t *testing.T) {
	a, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(a.BundlePath())
	if err != nil {
		t.Fatal(err)
	}
	own, err := os.ReadFile(a.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(bundle, bytes.TrimSpace(own)) {
		t.Fatal("bundle does not contain the CA certificate")
	}
	block, _ := pem.Decode(own)
	if block == nil {
		t.Fatal("CA file is not PEM")
	}
	found := false
	for rest := bundle; len(rest) > 0; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" && bytes.Equal(b.Bytes, block.Bytes) {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("bundle PEM blocks do not include the CA")
	}
}

func TestFirstUseByManyAtOnce(t *testing.T) {
	for range 20 {
		dir := t.TempDir()
		got := make([]*Authority, 8)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				a, err := Load(dir)
				if err != nil {
					t.Error(err)
				}
				got[i] = a
			})
		}
		wg.Wait()
		for _, a := range got {
			if a == nil || !a.cert.Equal(got[0].cert) {
				t.Fatal("callers got different authorities")
			}
		}
	}
}
