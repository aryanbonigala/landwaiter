package ca

import (
	"bytes"
	"encoding/pem"
	"syscall"
	"unsafe"
)

// systemRoots returns the certificates that the computer trusts. Windows has no file
// with them, and adds some only when a program asks for them.
func systemRoots() []byte {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return nil
	}
	// The store of the user, which includes that of the computer. Only for reading:
	// an account with few rights may not open it otherwise.
	const provSystem, currentUser, readOnly = 10, 1 << 16, 1 << 15
	store, err := syscall.CertOpenStore(provSystem, 0, 0, currentUser|readOnly, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return nil
	}
	defer syscall.CertCloseStore(store, 0)
	var out bytes.Buffer
	for c, _ := syscall.CertEnumCertificatesInStore(store, nil); c != nil; c, _ = syscall.CertEnumCertificatesInStore(store, c) {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: unsafe.Slice(c.EncodedCert, c.Length)})
	}
	return out.Bytes()
}
