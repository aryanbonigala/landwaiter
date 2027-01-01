//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// detach lets c go on when the terminal or the program that started it ends.
func detach(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

// again starts the program at self in place of this one, with the same arguments.
func again(self string) error { return syscall.Exec(self, os.Args, os.Environ()) }

// terminate asks a gateway to end.
func terminate(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
