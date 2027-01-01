package main

import (
	"os"
	"os/exec"
	"syscall"
)

// detach lets c go on when the terminal or the program that started it ends.
func detach(c *exec.Cmd) {
	const noWindow = 0x08000000 // CREATE_NO_WINDOW
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | noWindow}
}

// again starts the program at self with the same arguments. Windows cannot replace a
// running process, so it is a new one.
func again(self string) error {
	c := exec.Command(self, os.Args[1:]...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	detach(c)
	return c.Start()
}

// terminate ends a gateway at once: a process without a window cannot be asked to.
func terminate(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
