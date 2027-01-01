//go:build !windows

package artifact

import (
	"syscall"
	"time"
)

// cpuTime is what this process has used so far. Unlike the clock, it does not depend
// much on what else the computer is doing.
func cpuTime() time.Duration {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
