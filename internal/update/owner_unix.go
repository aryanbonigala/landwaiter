//go:build !windows

package update

import (
	"os"
	"syscall"
)

// exe is how the names of programs end.
const exe = ""

// replace puts the file at from in the place of the program at to.
func replace(from, to string) error { return os.Rename(from, to) }

// sameOwner gives a new file to the owner of the old one, because with sudo it would
// belong to root.
func sameOwner(f *os.File, old os.FileInfo) error {
	if st, ok := old.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		return f.Chown(int(st.Uid), int(st.Gid))
	}
	return nil
}
