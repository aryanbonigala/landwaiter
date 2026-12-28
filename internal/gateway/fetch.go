package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/intel"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

// maxArtifact bounds how much is spooled to disk for one download.
const maxArtifact = 4 << 30

// notPerformed is reported with every decision so that nobody mistakes the
// scope of the checks.
var notPerformed = []string{
	"behavioural sandbox execution",
	"provenance and signature verification",
	"native binary analysis",
	"typosquatting and maintainer-change analysis",
}

// handle processes one decrypted request to an inspected host.
func (g *Gateway) handle(w http.ResponseWriter, r *http.Request, scheme, host string) {
	name := strings.Split(host, ":")[0]
	if g.Policy.Trusts(name, r.URL.EscapedPath()) {
		g.forward(w, r, scheme, host, nil)
		return
	}
	if isGitService(r) {
		g.git(w, r, scheme, host)
		return
	}
	if g.Enforced && !readOnly(r) {
		g.refuse(w, r, name, "enforced mode permits downloads only")
		return
	}
	g.forward(w, r, scheme, host, g.inspectResponse)
}

// readOnly limits an enforced agent to requests that fetch. npm's audit
// endpoint is the one POST that installers need.
func readOnly(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Method == http.MethodHead ||
		r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/-/npm/v1/security/")
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

type responder func(w http.ResponseWriter, r *http.Request, scheme, host string, resp *http.Response)

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, scheme, host string, then responder) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host, out.Host = scheme, host, host
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	if then != nil {
		// A partial or encoded body cannot be judged as the artifact it becomes.
		for _, h := range []string{"Range", "If-Range", "Accept-Encoding"} {
			out.Header.Del(h)
		}
	}
	if r.ContentLength == 0 {
		out.Body = nil
	}
	resp, err := g.transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "landwaiter: upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { resp.Body.Close() }()
	if then != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if resp, err = g.follow(r, out, resp); err != nil {
			http.Error(w, "landwaiter: "+err.Error(), http.StatusBadGateway)
			return
		}
	}
	if then != nil && r.Method != http.MethodHead {
		then(w, r, scheme, host, resp)
		return
	}
	copyHeader(w, resp)
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, resp.Body)
}

// follow fetches what lies behind a redirect to a host that the gateway would
// only tunnel. The client would otherwise go there itself, past the inspection.
// This includes curl and wget, although they are inspected everywhere: their next
// request would not show where the download began, and that decides how it is
// judged. It always returns a response that the caller has to close.
func (g *Gateway) follow(r, out *http.Request, resp *http.Response) (*http.Response, error) {
	from, sameSite := out.URL, true
	jar, _ := cookiejar.New(nil)
	for hops := 0; ; hops++ {
		loc := resp.Header.Get("Location")
		if resp.StatusCode/100 == 3 && loc == "" && len(resp.Header["Location"]) > 1 { // some clients skip an empty one
			return resp, errors.New("cannot tell where the redirect leads")
		}
		if resp.StatusCode/100 != 3 || loc == "" { // curl follows every 3xx
			return resp, nil
		}
		to, err := from.Parse(loc)
		if err != nil || to.Hostname() == "" || to.Scheme != "https" && to.Scheme != "http" {
			return resp, errors.New("cannot tell where the redirect leads")
		}
		how := g.route(strings.TrimRight(strings.ToLower(to.Hostname()), "."), "")
		if hops == 0 && (how != tunnel || gitGoesOn(r)) {
			// The client gets the address as it was understood here. Node, for
			// one, reads a backslash as a slash and would go to another host.
			resp.Header.Set("Location", to.String())
			return resp, nil
		}
		if how == refuse || g.Enforced && (to.Scheme != "https" || to.Port() != "" && to.Port() != "443") {
			return resp, errors.New("redirect leads outside the enforced egress policy")
		}
		if hops == 10 {
			return resp, errors.New("too many redirects")
		}
		next, err := http.NewRequestWithContext(r.Context(), r.Method, to.String(), nil)
		if err != nil {
			return resp, err
		}
		// The login of the client is for the site that it asked, as long as the way
		// has not left it.
		sameSite = sameSite && to.Scheme == from.Scheme && strings.EqualFold(to.Host, from.Host)
		if sameSite {
			next.Header = out.Header.Clone()
			jar.SetCookies(from, resp.Cookies())
			set := jar.Cookies(to)
			if len(set) > 0 {
				next.Header.Del("Cookie")
			}
			for _, c := range out.Cookies() { // a renewed one replaces that of the client
				if len(set) > 0 && !slices.ContainsFunc(set, func(n *http.Cookie) bool { return n.Name == c.Name }) {
					next.AddCookie(c)
				}
			}
			for _, c := range set {
				next.AddCookie(c)
			}
		} else {
			for _, h := range []string{"User-Agent", "Accept"} {
				next.Header.Set(h, r.Header.Get(h))
			}
		}
		got, err := g.transport.RoundTrip(next)
		if err != nil {
			return resp, fmt.Errorf("upstream request failed: %w", err)
		}
		// These would count for the first address.
		if !sameSite {
			got.Header.Del("Set-Cookie")
		}
		for _, h := range []string{"Cache-Control", "Expires", "Age"} {
			got.Header.Del(h)
		}
		resp.Body.Close()
		resp, from = got, to
	}
}

// gitGoesOn reports whether r comes from git, which has to see a redirect because
// it sends its next request to the new address. It is inspected there, unless the
// policy of enforced mode allows the host without inspection. A tunnel is judged
// by the name in CONNECT, so that has to be git's too.
func gitGoesOn(r *http.Request) bool {
	connect, tunnelled := r.Context().Value(agentKey{}).(string)
	return isGitService(r) && strings.HasPrefix(r.UserAgent(), "git/") && (!tunnelled || strings.HasPrefix(connect, "git/"))
}

func copyHeader(w http.ResponseWriter, resp *http.Response) {
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	for _, h := range hopHeaders {
		w.Header().Del(h)
	}
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
}

// textOnly stops at the first NUL byte, unless any is set. Text has none, and an
// archive that passes for text has one before the content of its first file.
type textOnly struct {
	io.Reader
	any, binary bool
}

func (t *textOnly) Read(p []byte) (int, error) {
	n, err := t.Reader.Read(p)
	if i := bytes.IndexByte(p[:n], 0); i >= 0 && !t.any {
		t.binary = true
		return i, io.ErrUnexpectedEOF
	}
	return n, err
}

func flushCopy(w http.ResponseWriter, r io.Reader) {
	f, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func (g *Gateway) inspectResponse(w http.ResponseWriter, r *http.Request, scheme, host string, resp *http.Response) {
	name := strings.Split(host, ":")[0]
	body := bufio.NewReaderSize(resp.Body, 64<<10)
	ct := resp.Header.Get("Content-Type")
	at := resp.Request.URL // elsewhere if a redirect was followed
	stream := resp.StatusCode < 300 && !g.Enforced && strings.HasPrefix(ct, "text/event-stream") && !g.named(name) && !matchHost(name, g.found()) &&
		!runnableName(r.URL.Path) && !runnableName(at.Path)
	if stream {
		// An event starts with a field name, a colon or an empty line. Waiting for
		// more than one byte could hold up a live stream.
		b, _ := body.Peek(1)
		stream = len(b) == 0 || strings.Contains("deir:\r\n", string(b))
	}
	var head []byte
	if !stream {
		head, _ = body.Peek(512)
	}
	enc := strings.ToLower(strings.TrimSpace(strings.Join(resp.Header["Content-Encoding"], ",")))
	if resp.StatusCode >= 300 {
		// Many clients take the body of such a reply for the file. A message is
		// passed on, anything that would have to be inspected is left out.
		copyHeader(w, resp)
		if resp.StatusCode < 400 || enc != "" && enc != "identity" || isArtifact(name, r.URL.Path, ct, head) || isArtifact(at.Hostname(), at.Path, ct, head) {
			w.Header().Del("Content-Encoding")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(resp.StatusCode)
			return
		}
		w.WriteHeader(resp.StatusCode)
		flushCopy(w, body)
		return
	}
	if enc != "" && enc != "identity" {
		// We asked for no encoding. Some file servers label .tar.gz files this way.
		if artifact.Sniff(head) == artifact.FmtUnknown || enc != "gzip" && enc != "x-gzip" {
			g.refuse(w, r, name+r.URL.Path, "server sent a content encoding that cannot be inspected")
			return
		}
	}
	inspect := !stream && (isArtifact(name, r.URL.Path, ct, head) || isArtifact(at.Hostname(), at.Path, ct, head))
	// A JSON object is metadata, whatever type the registry claims.
	if isNpmMetadata(name, r) && (!inspect || bytes.HasPrefix(bytes.TrimSpace(head), []byte("{"))) {
		b, err := io.ReadAll(io.LimitReader(body, maxMetadata+1))
		if !inspect || err != nil || json.Valid(b) {
			g.npmMetadata(w, r, name, resp, b, err)
			return
		}
		body = bufio.NewReader(io.MultiReader(bytes.NewReader(b), body)) // a file that only starts like JSON
	}
	if !inspect {
		copyHeader(w, resp)
		w.WriteHeader(resp.StatusCode)
		text := &textOnly{Reader: body, any: !stream}
		flushCopy(w, text)
		if text.binary {
			g.log(ledger.Event{Session: session(r.Context()), Type: "refused", Verdict: policy.Blocked, Label: name + r.URL.Path, Reasons: []string{"an event stream turned out to be a file"}})
			panic(http.ErrAbortHandler) // so that the client sees a failed download
		}
		return
	}
	ref := identify(name, r.URL.EscapedPath())
	if last := at.Hostname(); ref.Kind == artifact.File && (matchHost(last, npmHosts) || matchHost(last, registryHosts) || matchHost(last, []string{"crates.io", "cdn.npmmirror.com"})) {
		ref = identify(last, at.EscapedPath()) // any other server could make up a name
	}
	if found := matchHost(name, g.found()); found || matchHost(name, g.Policy.InspectHosts) {
		ref = asPython(ref, r.URL.EscapedPath(), r.UserAgent())
		ref.Private = found && !g.named(name)
	}
	ref.Source = sourceURL(scheme, host, r.URL)
	if ref.Kind == artifact.File && !runnableName(r.URL.Path) && runnableName(at.Path) {
		ref.Source = sourceURL(at.Scheme, at.Host, at) // the name decides which rules apply
	}
	rec, spool, err := g.investigate(r.Context(), ref, matchHost(name, registryHosts), claimed(r.URL.Path, at.Path, resp.Header), body, resp.ContentLength, resp.Header.Get("Last-Modified"))
	if err != nil && r.Context().Err() != nil {
		return // nobody is left to tell
	}
	if err != nil {
		g.log(ledger.Event{Session: session(r.Context()), Type: "decision", Verdict: policy.Failed, Label: ref.Label(), Reasons: []string{"download could not be inspected"}})
		g.Log.Printf("investigate %s: %v", ref.Source, err)
		http.Error(w, "landwaiter: ANALYSIS_FAILED: download could not be inspected", http.StatusBadGateway)
		return
	}
	defer func() {
		spool.Close()
		g.retire(spool.Name(), rec)
		if g.OnRefused != nil && rec.Decision.Verdict != policy.Approved {
			g.OnRefused(rec)
		}
	}()
	if rec.Decision.Verdict != policy.Approved {
		deny(w, rec)
		return
	}
	copyHeader(w, resp)
	w.Header().Set("Content-Length", strconv.FormatInt(rec.Evidence.Ref.Size, 10))
	w.Header().Set("X-Landwaiter-Digest", rec.Evidence.Ref.Digest)
	w.WriteHeader(resp.StatusCode)
	// The descriptor opened before analysis is the one that is sent, so nothing
	// can swap the file in between.
	io.Copy(w, io.NewSectionReader(spool, 0, rec.Evidence.Ref.Size))
}

// deny explains a refusal in the forms package managers display.
func deny(w http.ResponseWriter, rec *ledger.Record) {
	msg := Explain(rec.Decision.Verdict, rec.Evidence.Ref.Label(), rec.Evidence.Ref.Digest, rec.Decision.Reasons)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Landwaiter-Verdict", string(rec.Decision.Verdict))
	w.WriteHeader(http.StatusForbidden)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// Explain is the one-line account of a decision.
func Explain(v policy.Verdict, label, digest string, reasons []string) string {
	return fmt.Sprintf("landwaiter %s %s (%s): %s", v, label, digest, strings.Join(reasons, "; "))
}

// investigate spools body, analyses it and records the decision. The returned
// file is open and positioned anywhere; the caller owns it.
func (g *Gateway) investigate(ctx context.Context, ref artifact.Ref, registry bool, names claims, body io.Reader, want int64, modified string) (*ledger.Record, *os.File, error) {
	start := time.Now()
	f, err := os.CreateTemp(filepath.Join(g.Ledger.Dir, "quarantine"), "incoming-*")
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*ledger.Record, *os.File, error) {
		f.Close()
		os.Remove(f.Name())
		return nil, nil, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxArtifact+1))
	switch {
	case err != nil:
		return fail(err)
	case n > maxArtifact:
		return fail(errors.New("artifact is larger than the inspection limit"))
	case want >= 0 && n != want:
		return fail(fmt.Errorf("short download: %d of %d bytes", n, want))
	}
	named, broken := ref, false
	fits := names.fits(ref.Kind, false, false)
	if !fits { // the name asks for a format, so it is worth the work to look
		zip, tar := artifact.PackageFormat(f, n)
		fits = names.fits(ref.Kind, zip, tar)
	}
	if !fits {
		// Judged as a plain file, and refused, because npm or pip may still find a
		// package in it. The name is looked up all the same.
		broken = true
		ref = artifact.Ref{Kind: artifact.File, Source: ref.Source, Private: ref.Private}
	}
	ref.Size, ref.Digest = n, "sha256:"+hex.EncodeToString(h.Sum(nil))

	ev := policy.Evidence{Ref: ref, Skipped: notPerformed}
	switch {
	case broken:
		ev.Failures = append(ev.Failures, "it is named like a package or an archive, but it is not one that can be inspected")
	case registry && ref.Kind == artifact.File:
		ev.Failures = append(ev.Failures, "package name and version could not be determined")
	}
	if t, err := http.ParseTime(modified); err == nil {
		ev.AgeHours = max(time.Since(t).Hours(), 0.01)
	}
	intelDone := g.lookup(ctx, named)
	cached := g.static(ctx, &ev, func() *artifact.Contents {
		return artifact.Open(f, n, path.Base(ref.Source), artifact.DefaultLimits)
	})
	rec, err := g.decide(ctx, &ev, f.Name(), intelDone, start, cached)
	if err != nil {
		return fail(err)
	}
	return rec, f, nil
}

type intelResult struct {
	rep *intel.Report
	err error
}

// lookup starts the intelligence query so it runs alongside the analysis.
func (g *Gateway) lookup(ctx context.Context, ref artifact.Ref) <-chan intelResult {
	ch := make(chan intelResult, 1)
	if !intel.Supports(ref) {
		ch <- intelResult{}
		return ch
	}
	go func() {
		rep, err := g.Intel.Lookup(ctx, ref)
		ch <- intelResult{rep, err}
	}()
	return ch
}

// static fills in the static analysis, from cache when bytes, identity and
// rules are unchanged. It reports whether the cache was used.
func (g *Gateway) static(ctx context.Context, ev *policy.Evidence, open func() *artifact.Contents) bool {
	label := ev.Ref.Label()
	if ev.Ref.Kind == artifact.File {
		label = path.Base(ev.Ref.Source) // the name decides which rules apply
	}
	if len(g.Policy.InspectHosts) > 0 {
		label += " inspecting " + strings.Join(g.Policy.InspectHosts, ",") // the rules use them
	}
	if res, opaque, ok := g.Ledger.Static(ev.Ref.Digest, label); ok {
		ev.Static, ev.Opaque = res, opaque && ev.Ref.Kind == artifact.File
		return true
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	case <-ctx.Done():
		ev.Failures = append(ev.Failures, "static analysis was cancelled")
		return false
	}
	defer func() {
		// A parser bug on hostile input must not become an approval.
		if p := recover(); p != nil {
			g.Log.Printf("analysis panic for %s: %v", ev.Ref.Digest, p)
			ev.Failures = append(ev.Failures, "static analysis crashed")
		}
	}()
	c := open()
	ev.Static = analyze.Run(ev.Ref, c, g.Policy.InspectHosts...)
	ev.Opaque = c.Opaque && ev.Ref.Kind == artifact.File
	if ev.Static.Incomplete {
		ev.Failures = append(ev.Failures, "static analysis did not finish")
		return false
	}
	if c.Failed {
		ev.Failures = append(ev.Failures, "artifact could not be read completely")
		return false
	}
	if err := g.Ledger.SaveStatic(ev.Ref.Digest, label, ev.Static, c.Opaque); err != nil {
		g.Log.Printf("static cache: %v", err)
	}
	return false
}

func (g *Gateway) decide(ctx context.Context, ev *policy.Evidence, file string, ch <-chan intelResult, start time.Time, cached bool) (*ledger.Record, error) {
	in := <-ch
	ev.Intel = in.rep
	if in.err != nil {
		g.Log.Printf("intelligence for %s: %v", ev.Ref.Label(), in.err)
		if g.Policy.IntelRequired {
			ev.Failures = append(ev.Failures, "malware intelligence could not be checked")
		} else {
			ev.Skipped = append([]string{"malware intelligence (unavailable)"}, ev.Skipped...)
		}
	}
	if ev.Ref.Private {
		ev.Skipped = append([]string{"malware intelligence, so as not to send names from your private registry to OSV"}, ev.Skipped...)
	}
	human, err := g.Ledger.Approval(ev.Ref.Digest)
	if err != nil {
		return nil, fmt.Errorf("approvals: %w", err)
	}
	ev.Human = human
	d := g.Policy.Evaluate(*ev)
	if g.OnInstall != nil && file != "" && human == nil && ev.Static.RunsOnInstall && d.Verdict == policy.Approved {
		ev.Observed, err = g.OnInstall(ctx, ev.Ref, file)
		if ctx.Err() != nil {
			return nil, ctx.Err() // the client gave up; its next try gets the answer
		}
		if err != nil {
			g.Log.Printf("sandbox for %s: %v", ev.Ref.Label(), err)
			ev.Failures = append(ev.Failures, "it runs code during installation, and the sandbox that should try it first did not work")
		}
		d = g.Policy.Evaluate(*ev)
	}
	rec := &ledger.Record{Session: session(ctx), Time: time.Now().UTC(), Evidence: *ev, Decision: d,
		Millis: time.Since(start).Milliseconds(), Cached: cached}
	return rec, g.Ledger.Save(*rec)
}

// retire deletes released spools and keeps refused ones as evidence.
func (g *Gateway) retire(name string, rec *ledger.Record) {
	if rec.Decision.Verdict == policy.Approved {
		os.Remove(name)
		return
	}
	hexDigest := strings.TrimPrefix(rec.Evidence.Ref.Digest, "sha256:")
	if err := os.Rename(name, filepath.Join(filepath.Dir(name), hexDigest)); err != nil {
		os.Remove(name)
	}
}

func gunzip(b []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err == nil && int64(len(out)) > limit {
		err = errors.New("request is too large")
	}
	return out, err
}
