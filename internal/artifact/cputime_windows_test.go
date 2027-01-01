package artifact

import (
	"syscall"
	"time"
)

// cpuTime is what this process has used so far. Unlike the clock, it does not depend
// much on what else the computer is doing.
func cpuTime() time.Duration {
	var created, ended, kernel, user syscall.Filetime
	h, _ := syscall.GetCurrentProcess()
	syscall.GetProcessTimes(h, &created, &ended, &kernel, &user)
	used := func(f syscall.Filetime) int64 { return int64(f.HighDateTime)<<32 | int64(f.LowDateTime) }
	return time.Duration(used(kernel)+used(user)) * 100
}
