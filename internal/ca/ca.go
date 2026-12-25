// Package ca manages the per-installation certificate authority that lets the
// gateway read HTTPS downloads.
//
// The CA is never added to an operating-system or browser trust store. Only
// processes that receive the gateway's environment variables trust it.
package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	certFile   = "ca.pem"
	keyFile    = "ca-key.pem"
	bundleFile = "ca-bundle.pem"
	leafTTL    = 24 * time.Hour
)

// systemBundles are the usual locations of the platform's PEM root bundle.
var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// Authority issues short-lived leaf certificates for intercepted hosts.
type Authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	dir  string

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// Load opens the authority in dir, creating it on first use.
func Load(dir string) (*Authority, error) { return load(dir, false) }

// Repair is Load for the gateway. It replaces a pair that does not match, which
// v0.1.4 and older could leave behind. Only the gateway may do so: one that is
// already running would go on signing with the old key.
func Repair(dir string) (*Authority, error) { return load(dir, true) }

func load(dir string, repair bool) (*Authority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Commands started together would otherwise each create one, and leave the
	// key of the first beside the certificate of the second.
	// A file, because a lock on NFS needs something opened for writing.
	lock, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	a := &Authority{dir: dir, leaves: map[string]*tls.Certificate{}}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
	switch {
	case err == nil:
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("ca: unexpected private key type")
		}
		if a.cert, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, err
		}
		a.key = key
		if time.Until(a.cert.NotAfter) < 7*24*time.Hour {
			if err := a.create(); err != nil {
				return nil, err
			}
		}
	case errors.Is(err, os.ErrNotExist), repair && mismatch(err):
		if err := a.create(); err != nil {
			return nil, err
		}
	case mismatch(err):
		return nil, fmt.Errorf("ca: %w; run `landwaiter stop` if it is running, then `landwaiter start`", err)
	default:
		return nil, fmt.Errorf("ca: %w", err)
	}
	return a, a.writeBundle()
}

// CertPath is the CA certificate alone, for variables that add a root.
func (a *Authority) CertPath() string { return filepath.Join(a.dir, certFile) }

// BundlePath is the system roots plus the CA, for variables that replace them.
func (a *Authority) BundlePath() string { return filepath.Join(a.dir, bundleFile) }

func mismatch(err error) bool {
	return err != nil && strings.Contains(err.Error(), "private key does not match public key")
}

func (a *Authority) create() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "landwaiter local inspection CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if a.cert, err = x509.ParseCertificate(der); err != nil {
		return err
	}
	a.key = key
	if err := writePEM(filepath.Join(a.dir, keyFile), "PRIVATE KEY", keyDER, 0o600); err != nil {
		return err
	}
	return writePEM(a.CertPath(), "CERTIFICATE", der, 0o644)
}

func (a *Authority) writeBundle() error {
	var roots []byte
	for _, p := range systemBundles {
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("BEGIN CERTIFICATE")) {
			roots = append(b, '\n')
			break
		}
	}
	own, err := os.ReadFile(a.CertPath())
	if err != nil {
		return err
	}
	return writeAtomic(a.BundlePath(), append(roots, own...), 0o644)
}

// Leaf returns a certificate for host, minting one if needed.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c := a.leaves[host]; c != nil && time.Until(c.Leaf.NotAfter) > time.Hour {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafTTL),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key, Leaf: leaf}
	if len(a.leaves) > 4096 {
		clear(a.leaves)
	}
	a.leaves[host] = c
	return c, nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return writeAtomic(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func writeAtomic(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
