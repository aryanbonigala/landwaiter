//go:build !windows

package ca

import (
	"os"
	"syscall"
)

// lockFile waits until no other process has f locked. Closing f ends the lock.
func lockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX) }
