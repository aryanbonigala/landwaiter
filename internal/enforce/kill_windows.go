package enforce

import (
	"os/exec"
	"strconv"
)

// killAll makes the end of a command also the end of the programs that it started. Git
// for Windows starts itself again.
func killAll(c *exec.Cmd) {
	c.Cancel = func() error {
		exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
		return c.Process.Kill()
	}
}
