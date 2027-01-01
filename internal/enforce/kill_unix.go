//go:build !windows

package enforce

import (
	"os/exec"
	"syscall"
)

// killAll makes the end of a command also the end of the programs that it started.
func killAll(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
}
