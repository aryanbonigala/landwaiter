package main

import (
	"crypto/x509"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The program as a user has it: start, status, a command through the gateway, stop.
func TestLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	bin := filepath.Join(t.TempDir(), "landwaiter")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	h := filepath.Join(t.TempDir(), "home")
	os.MkdirAll(h, 0o700)
	os.WriteFile(filepath.Join(h, "policy.json"), []byte(`{"update_after_days":0,"recheck":false}`), 0o600)
	run := func(args ...string) (string, error) {
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), "LANDWAITER_HOME="+h, "LANDWAITER_ADDR="+addr)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	defer run("stop")
	if out, err := run("status"); err == nil {
		t.Errorf("status before the start: %s", out)
	}
	for range 2 { // the second time it runs already
		if out, err := run("start"); err != nil {
			t.Fatalf("start: %v %s", err, out)
		}
	}
	if out, err := run("status"); err != nil || !strings.Contains(out, "running") {
		t.Errorf("status: %v %s", err, out)
	}
	// A command that needs no network.
	if out, err := run("exec", "--", "go", "version"); err != nil || !strings.Contains(out, "go version go") {
		t.Errorf("exec: %v %s", err, out)
	}
	if _, err := run("exec", "--", "go", "no-such-command"); err == nil {
		t.Error("exec hides that the command failed")
	}
	b, err := os.ReadFile(filepath.Join(h, "ca", "ca-bundle.pem"))
	if n := strings.Count(string(b), "BEGIN CERTIFICATE"); err != nil || n < 2 || !x509.NewCertPool().AppendCertsFromPEM(b) {
		t.Errorf("%d certificates in the bundle, %v", n, err)
	}
	if out, err := run("stop"); err != nil {
		t.Fatalf("stop: %v %s", err, out)
	}
	for end := time.Now().Add(20 * time.Second); healthy(addr); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running after stop")
		}
	}
	if _, err := run("status"); err == nil {
		t.Error("status after the stop says that it runs")
	}
}
