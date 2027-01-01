// Package private makes folders that only their owner can use.
package private

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var fromText = syscall.NewLazyDLL("advapi32.dll").NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")

// MkdirAll makes a folder for its owner alone, as mode 0700 does elsewhere. Windows has
// no modes, and outside the user's own folder everybody may read a new one. A folder
// that is there already keeps its rights.
func MkdirAll(path string) error {
	if i, err := os.Stat(path); err == nil && i.IsDir() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	sd, err := descriptor()
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := syscall.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	if err := syscall.CreateDirectory(name, &sa); err != nil && err != syscall.ERROR_ALREADY_EXISTS {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}

// descriptor gives full control to the user, administrators and the system, also over
// what is put into the folder later. P leaves out what the folder above allows.
func descriptor() (sd uintptr, err error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return 0, err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return 0, err
	}
	sid, err := u.User.Sid.String()
	if err != nil {
		return 0, err
	}
	text, err := syscall.UTF16PtrFromString("D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	if err != nil {
		return 0, err
	}
	if ok, _, err := fromText.Call(uintptr(unsafe.Pointer(text)), 1, uintptr(unsafe.Pointer(&sd)), 0); ok == 0 {
		return 0, err
	}
	return sd, nil
}
