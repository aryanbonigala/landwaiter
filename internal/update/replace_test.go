package update

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// An update replaces the program while the gateway runs from the same file.
func TestReplaceWhileItRuns(t *testing.T) {
	if os.Getenv("LANDWAITER_TEST_WAIT") != "" {
		fmt.Println("ready")
		io.Copy(io.Discard, os.Stdin) // until the other side closes it
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "landwaiter"+exe)
	if err := copyFile(self, bin); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(bin, "-test.run=^TestReplaceWhileItRuns$")
	c.Env = append(os.Environ(), "LANDWAITER_TEST_WAIT=1")
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil {
		t.Fatalf("%q %v", line, err)
	}
	next := filepath.Join(dir, "next")
	os.WriteFile(next, []byte("new"), 0o755)
	if err := replace(next, bin); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "new" {
		t.Errorf("the program is not the new one: %d bytes", len(b))
	}
	in.Close()
	if err := c.Wait(); err != nil {
		t.Errorf("the running program was disturbed: %v", err)
	}
	// What was moved aside has a name that the next update removes.
	left, _ := os.ReadDir(dir)
	for _, f := range left {
		ours, _ := filepath.Match(".landwaiter-update-*", f.Name())
		if f.Name() != "landwaiter"+exe && !ours {
			t.Errorf("left behind: %s", f.Name())
		}
	}
}
