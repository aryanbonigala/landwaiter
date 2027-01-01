//go:build !windows

package ca

import (
	"bytes"
	"os"
)

// systemBundles are the usual locations of the platform's PEM root bundle.
var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// systemRoots returns the certificates that the computer trusts.
func systemRoots() []byte {
	for _, p := range systemBundles {
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("BEGIN CERTIFICATE")) {
			return append(b, '\n')
		}
	}
	return nil
}
