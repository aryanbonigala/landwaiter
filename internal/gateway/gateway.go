// Package gateway is the acquisition broker: an HTTP(S) proxy that holds each
// download until it has been inspected and then releases the same bytes.
package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ca"
	"github.com/aryanbonigala/landwaiter/internal/intel"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
	"github.com/aryanbonigala/landwaiter/internal/registries"
)

// HealthHost is a reserved name the gateway answers itself.
const HealthHost = "landwaiter.invalid"

// Gateway is the broker. Create it with New.
type Gateway struct {
	CA     *ca.Authority
	Ledger *ledger.Ledger
	Policy policy.Policy
	Intel  *intel.OSV
	// Enforced turns on default-deny egress for a confined agent.
	Enforced bool
	Log      *log.Logger
	// OnRefused, if set, is told about each refused file once it is kept.
	OnRefused func(*ledger.Record)
	// OnInstall, if set, runs a file that is about to be approved and executes
	// code during installation. What it returns is added to the evidence. An
	// error is a failed check. It may outlast ctx, which is the client's.
	OnInstall func(ctx context.Context, ref artifact.Ref, file string) ([]analyze.Finding, error)

	transport *http.Transport
	// quarantineURL redirects the inspecting git in tests.
	quarantineURL func(scheme, host, repo string) string
	slots         chan struct{} // bounds concurrent analyses
	tunnels       sync.Map      // hosts already logged as tunnelled

	registriesMu sync.Mutex
	registries   []string // found in the user's settings
	registriesAt time.Time
}

// artifactHosts serve software. Everything they return is inspected, apart
// from the metadata that classify recognises.
var artifactHosts = []string{
	"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "npm.jsr.io",
	"pypi.org", "files.pythonhosted.org", "download.pytorch.org",
	"static.crates.io", "index.crates.io", "crates.io",
	"github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
	"release-assets.githubusercontent.com", "gist.github.com", "gist.githubusercontent.com",
	"gitlab.com", "bitbucket.org", "codeberg.org", "cdn.sheetjs.com",
	"media.githubusercontent.com", "cdn.npmmirror.com",
}

// inspectingClients honour the CA bundle variables, so their traffic to any
// host can be inspected.
var inspectingClients = []string{"curl/", "wget/", "git/"}

// New returns a gateway ready to serve.
func New(a *ca.Authority, l *ledger.Ledger, p policy.Policy, enforced bool, lg *log.Logger) *Gateway {
	g := &Gateway{CA: a, Ledger: l, Policy: p, Enforced: enforced, Log: lg,
		slots: make(chan struct{}, max(2, runtime.NumCPU()/2))}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if enforced {
		// Checked after name resolution, so DNS cannot point a public name inward.
		d.ControlContext = func(_ context.Context, _, addr string, _ rawConn) error { return publicOnly(addr) }
	}
	g.transport = &http.Transport{
		DialContext:           d.DialContext,
		Proxy:                 nil, // never the environment: it may point back at us
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	g.Intel = &intel.OSV{URL: intel.DefaultURL, Client: &http.Client{Transport: g.transport}, TTL: time.Hour}
	return g
}

func publicOnly(addr string) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return err
	}
	ip := ap.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return fmt.Errorf("address %s is not public", ip)
	}
	return nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Serve accepts proxy connections until ctx ends.
func (g *Gateway) Serve(ctx context.Context, l net.Listener) error {
	s := &http.Server{Handler: g, ReadHeaderTimeout: 30 * time.Second, ErrorLog: g.Log}
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func matchHost(host string, list []string) bool {
	return slices.ContainsFunc(list, func(h string) bool {
		return host == h || strings.HasPrefix(h, ".") && strings.HasSuffix(host, h)
	})
}

type mode int

const (
	inspect mode = iota
	tunnel
	refuse
)

// route decides what happens to a connection to host.
func (g *Gateway) route(host, agent string) mode {
	agent = strings.ToLower(agent)
	known := g.named(host) || !g.Enforced && matchHost(host, g.found())
	if g.Enforced {
		switch {
		case known:
			return inspect
		case matchHost(host, g.Policy.EgressAllow):
			return tunnel
		}
		return refuse
	}
	if runtime.GOOS == "darwin" && strings.HasPrefix(agent, "go-http-client/") {
		// Go programs on macOS use the system keychain and ignore SSL_CERT_FILE,
		// so inspecting them would only break them.
		return tunnel
	}
	if known || slices.ContainsFunc(inspectingClients, func(c string) bool { return strings.HasPrefix(agent, c) }) {
		return inspect
	}
	return tunnel
}

// named reports whether host is well known or listed in the policy.
func (g *Gateway) named(host string) bool {
	return matchHost(host, artifactHosts) || matchHost(host, g.Policy.InspectHosts)
}

// found returns the registries from the user's settings, which can grow while
// the gateway runs.
func (g *Gateway) found() []string {
	g.registriesMu.Lock()
	defer g.registriesMu.Unlock()
	if at := registries.Changed(g.Ledger.Dir); !at.Equal(g.registriesAt) {
		l, err := registries.Load(g.Ledger.Dir)
		if err != nil {
			g.Log.Printf("registries: %v", err)
			return g.registries
		}
		g.registries, g.registriesAt = l, at
	}
	return g.registries
}

// ServeHTTP handles CONNECT and plain-HTTP proxy requests.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(withSession(r.Context(), r.Header.Get("Proxy-Authorization")))
	if r.Method == http.MethodConnect {
		g.connect(w, r)
		return
	}
	if r.URL.Host == HealthHost {
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "landwaiter ok\n")
		return
	}
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		http.Error(w, "landwaiter is a proxy, not a web server", http.StatusBadRequest)
		return
	}
	host := strings.TrimRight(strings.ToLower(r.URL.Hostname()), ".")
	target := host
	if strings.Contains(host, ":") {
		target = "[" + host + "]"
	}
	if p := r.URL.Port(); p != "" {
		target += ":" + p
	}
	switch g.route(host, r.UserAgent()) {
	case refuse:
		g.refuse(w, r, host, "host is outside the enforced egress policy")
	case tunnel:
		g.logTunnel(host)
		g.forward(w, r, "http", target, nil)
	default:
		g.handle(w, r, "http", target)
	}
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	how := g.route(host, r.UserAgent())
	if g.Enforced && port != "443" {
		how = refuse
	}
	if how == refuse {
		g.refuse(w, r, host, "host is outside the enforced egress policy")
		return
	}
	var up net.Conn
	if how == tunnel {
		if up, err = g.transport.DialContext(r.Context(), "tcp", r.Host); err != nil {
			http.Error(w, "landwaiter: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	client := net.Conn(&bufferedConn{Conn: conn, r: buf.Reader})
	if how == tunnel {
		g.logTunnel(host)
		splice(client, up)
		return
	}
	target := host
	if port != "443" {
		target = net.JoinHostPort(host, port)
	}
	serve := func(c net.Conn, scheme string) {
		serveConn(c, http.HandlerFunc(func(w http.ResponseWriter, inner *http.Request) {
			ctx := context.WithValue(inner.Context(), sessionKey{}, session(r.Context()))
			g.handle(w, inner.WithContext(context.WithValue(ctx, agentKey{}, r.UserAgent())), scheme, target)
		}), g.Log)
	}
	// npm also asks for a tunnel to registries that use plain HTTP.
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	first, err := buf.Reader.Peek(1)
	conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	if !g.Enforced && first[0] != 0x16 { // not the start of a TLS handshake
		serve(client, "http")
		return
	}
	serve(tls.Server(client, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// The name comes from CONNECT, not SNI, so the two cannot disagree.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return g.CA.Leaf(host) },
	}), "https")
}

func (g *Gateway) logTunnel(host string) {
	if _, seen := g.tunnels.LoadOrStore(host, true); !seen {
		g.log(ledger.Event{Type: "tunnel", Label: host, Reasons: []string{"passed through without inspection"}})
	}
}

func (g *Gateway) log(e ledger.Event) {
	if err := g.Ledger.Log(e); err != nil {
		g.Log.Printf("ledger: %v", err)
	}
}

func (g *Gateway) refuse(w http.ResponseWriter, r *http.Request, label, why string) {
	g.log(ledger.Event{Session: session(r.Context()), Type: "refused", Verdict: policy.Blocked, Label: label, Reasons: []string{why}})
	http.Error(w, "landwaiter: "+why, http.StatusForbidden)
}

func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if c, ok := dst.(interface{ CloseWrite() error }); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	// Give the other direction a moment to drain, then let the deferred closes end it.
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}
}
