package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

func TestRecheckExitCodes(t *testing.T) {
	t.Run("clean", func(t *testing.T) {
		home, led := testHome(t)
		saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('a')), time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
		srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{}`)
		})
		code, out, err := runRecheck(t, home, srv, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code != 0 {
			t.Fatalf("exit %d, want 0\n%s", code, out)
		}
		if strings.Contains(out, "MALICIOUS") {
			t.Fatalf("clean package reported as malicious:\n%s", out)
		}
	})
	t.Run("malicious", func(t *testing.T) {
		home, led := testHome(t)
		when := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
		ref := npmRef("evil", "1.2.3", digest('b'))
		saveApproved(t, led, ref, when)
		srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"vulns":[{"id":"MAL-2026-1"}]}`)
		})
		code, out, err := runRecheck(t, home, srv, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code != 1 {
			t.Fatalf("exit %d, want 1\n%s", code, out)
		}
		for _, want := range []string{"evil", "1.2.3", ref.Digest, "MAL-2026-1", "2026-03-04"} {
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		}
	})
	t.Run("unchecked", func(t *testing.T) {
		home, led := testHome(t)
		saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('c')), time.Now().UTC())
		srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "nope", http.StatusInternalServerError)
		})
		code, out, err := runRecheck(t, home, srv, nil)
		if err != nil {
			t.Fatal(err)
		}
		if code != 2 {
			t.Fatalf("exit %d, want 2\n%s", code, out)
		}
		if !strings.Contains(strings.ToLower(out), "not checked") {
			t.Fatalf("failed lookup not reported as not checked:\n%s", out)
		}
	})
}

func TestRecheckFailedLookupIsNotClean(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("ok", "1.0.0", digest('d')), time.Now().UTC())
	saveApproved(t, led, npmRef("maybe", "2.0.0", digest('e')), time.Now().UTC())
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Package struct{ Name string }
		}
		json.NewDecoder(r.Body).Decode(&q)
		if q.Package.Name == "maybe" {
			http.Error(w, "nope", http.StatusBadGateway)
			return
		}
		io.WriteString(w, `{}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 2 {
		t.Fatalf("exit %d, want 2 when a lookup failed and nothing was malicious\n%s", code, out)
	}
	if !strings.Contains(strings.ToLower(out), "not checked") {
		t.Fatalf("failed lookup missing:\n%s", out)
	}
}

func TestRecheckMaliciousBeatsUnchecked(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("evil", "1.0.0", digest('f')), time.Now().UTC())
	saveApproved(t, led, npmRef("maybe", "2.0.0", digest('1')), time.Now().UTC())
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Package struct{ Name string }
		}
		json.NewDecoder(r.Body).Decode(&q)
		if q.Package.Name == "maybe" {
			http.Error(w, "nope", http.StatusBadGateway)
			return
		}
		io.WriteString(w, `{"vulns":[{"id":"MAL-9"}]}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1 when something is malicious\n%s", code, out)
	}
}

func TestRecheckDeduplicatesLookups(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("dup", "1.0.0", digest('2')), time.Now().UTC())
	saveApproved(t, led, npmRef("dup", "1.0.0", digest('3')), time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if n.Load() != 1 {
		t.Fatalf("lookups = %d, want 1 for the same ecosystem, name and version", n.Load())
	}
}

func TestRecheckSendsOnlyNameAndVersion(t *testing.T) {
	home, led := testHome(t)
	ref := artifact.Ref{
		Kind: artifact.NPM, Name: "left-pad", Version: "1.3.0",
		Source: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
		Digest: digest('4'), Size: 99,
	}
	saveApproved(t, led, ref, time.Now().UTC())
	var bodies [][]byte
	var mu sync.Mutex
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, b)
		mu.Unlock()
		io.WriteString(w, `{}`)
	})
	if _, _, err := runRecheck(t, home, srv, nil); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 1 {
		t.Fatalf("requests = %d, want 1", len(bodies))
	}
	var q map[string]any
	if err := json.Unmarshal(bodies[0], &q); err != nil {
		t.Fatal(err)
	}
	for k := range q {
		if k != "version" && k != "package" {
			t.Errorf("unexpected field %q in %s", k, bodies[0])
		}
	}
	pkg, _ := q["package"].(map[string]any)
	for k := range pkg {
		if k != "name" && k != "ecosystem" {
			t.Errorf("unexpected package field %q in %s", k, bodies[0])
		}
	}
	if q["version"] != "1.3.0" || pkg["name"] != "left-pad" || pkg["ecosystem"] != "npm" {
		t.Fatalf("query = %s", bodies[0])
	}
	raw := string(bodies[0])
	for _, leak := range []string{ref.Digest, ref.Source, "sha256", "registry.npmjs.org"} {
		if strings.Contains(raw, leak) {
			t.Errorf("request leaked %q: %s", leak, raw)
		}
	}
}

func TestRecheckSkipsGitURLsAndFiles(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('5')), time.Now().UTC())
	saveApproved(t, led, artifact.Ref{Kind: artifact.Git, Name: "github.com/org/repo", Version: "abcdef123456", Source: "https://github.com/org/repo", Digest: "git:" + strings.Repeat("a", 40)}, time.Now().UTC())
	saveApproved(t, led, artifact.Ref{Kind: artifact.File, Source: "https://example.invalid/install.sh", Digest: digest('6')}, time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "github.com") || strings.Contains(string(b), "example.invalid") {
			t.Errorf("looked up a git repo or URL: %s", b)
		}
		io.WriteString(w, `{}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if n.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", n.Load())
	}
	if !strings.Contains(out, "2") {
		t.Fatalf("did not print how many were not covered:\n%s", out)
	}
}

func TestRecheckJSONAndDisclaimer(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('7')), time.Now().UTC())
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) })
	_, text, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(text), "downloaded") || !strings.Contains(strings.ToLower(text), "installed") {
		t.Fatalf("text output must say it knows what was downloaded, not where it is installed:\n%s", text)
	}
	code, out, err := runRecheck(t, home, srv, []string{"--json"})
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
}

func TestRecheckLogsNewMalwareOnce(t *testing.T) {
	home, led := testHome(t)
	ref := npmRef("evil", "9.9.9", digest('8'))
	saveApproved(t, led, ref, time.Now().UTC())
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"vulns":[{"id":"MAL-ONCE"}]}`)
	})
	if code, out, err := runRecheck(t, home, srv, nil); err != nil || code != 1 {
		t.Fatalf("first run: code %d err %v\n%s", code, err, out)
	}
	if code, out, err := runRecheck(t, home, srv, nil); err != nil || code != 1 {
		t.Fatalf("second run: code %d err %v\n%s", code, err, out)
	}
	events, err := led.Events(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Type == "recheck" && e.Digest == ref.Digest {
			n++
			if e.Verdict != policy.Blocked {
				t.Errorf("recheck event verdict = %s", e.Verdict)
			}
		}
	}
	if n != 1 {
		t.Fatalf("recheck events = %d, want 1", n)
	}
}

// The same bytes can be published under two names, and only one be reported.
func TestRecheckSeesEveryNameAndMissingRecords(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("@evil/one", "1.0.0", digest('a')), time.Now().UTC())
	saveApproved(t, led, npmRef("innocent", "1.0.0", digest('a')), time.Now().UTC())
	if err := os.RemoveAll(filepath.Join(home, "records")); err != nil {
		t.Fatal(err)
	}
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), `"@evil/one"`) {
			io.WriteString(w, `{"vulns":[{"id":"MAL-1"}]}`)
			return
		}
		io.WriteString(w, `{}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil || code != 1 || !strings.Contains(out, "npm:@evil/one@1.0.0") {
		t.Fatalf("exit %d, %v\n%s", code, err, out)
	}
}

func TestRecheckUnreadableStateIsNotAMalwareReport(t *testing.T) {
	home, _ := testHome(t)
	if err := os.Mkdir(filepath.Join(home, "events.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) })
	if code, _, err := runRecheck(t, home, srv, nil); err == nil || code != 2 {
		t.Fatalf("exit %d, %v", code, err)
	}
}

func TestRecheckIgnoresUnapproved(t *testing.T) {
	home, led := testHome(t)
	ref := npmRef("blocked-pkg", "1.0.0", digest('9'))
	if err := led.Save(ledger.Record{
		Time:     time.Now().UTC(),
		Evidence: policy.Evidence{Ref: ref},
		Decision: policy.Decision{Verdict: policy.Blocked, Reasons: []string{"no"}},
	}); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{"vulns":[{"id":"MAL-X"}]}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if n.Load() != 0 {
		t.Fatalf("looked up a package that was never given")
	}
}

func TestRecheckUsesPastApprovalEvenIfLaterBlocked(t *testing.T) {
	home, led := testHome(t)
	ref := npmRef("once-ok", "1.0.0", digest('0'))
	when := time.Date(2026, 2, 3, 0, 0, 0, 0, time.UTC)
	saveApproved(t, led, ref, when)
	if err := led.Save(ledger.Record{
		Time:     time.Now().UTC(),
		Evidence: policy.Evidence{Ref: ref},
		Decision: policy.Decision{Verdict: policy.Blocked, Reasons: []string{"later"}},
	}); err != nil {
		t.Fatal(err)
	}
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"vulns":[{"id":"MAL-LATER"}]}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 1 {
		t.Fatalf("exit %d, want 1 for a package that was given earlier\n%s", code, out)
	}
	if !strings.Contains(out, "MAL-LATER") || !strings.Contains(out, ref.Digest) {
		t.Fatalf("missing finding:\n%s", out)
	}
}

func TestRecheckBypassesCacheAndLimitsConcurrency(t *testing.T) {
	home, led := testHome(t)
	for i := 0; i < 10; i++ {
		saveApproved(t, led, npmRef("pkg"+string(rune('a'+i)), "1.0.0", digest(byte('a'+i))), time.Now().UTC())
	}
	var inflight, peak, total atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		total.Add(1)
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		inflight.Add(-1)
		io.WriteString(w, `{}`)
	})
	code, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if total.Load() != 10 {
		t.Fatalf("lookups = %d, want 10 fresh queries", total.Load())
	}
	if peak.Load() > 8 {
		t.Fatalf("peak concurrent lookups = %d, want at most 8", peak.Load())
	}
	if peak.Load() < 2 {
		t.Fatalf("peak concurrent lookups = %d, lookups do not appear to run together", peak.Load())
	}
}

func TestRecheckCleansUntrustedNames(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("evil\x1b[31m", "1.0.0", digest('a')), time.Now().UTC())
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"vulns":[{"id":"MAL-ESC"}]}`)
	})
	_, out, err := runRecheck(t, home, srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("raw escape reached the terminal:\n%q", out)
	}
}

func testHome(t *testing.T) (string, *ledger.Ledger) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("LANDWAITER_HOME", home)
	led, err := ledger.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	return home, led
}

func digest(b byte) string {
	return "sha256:" + strings.Repeat(string(b), 64)
}

func npmRef(name, version, d string) artifact.Ref {
	return artifact.Ref{Kind: artifact.NPM, Name: name, Version: version, Source: "https://registry.npmjs.org/" + name, Digest: d, Size: 1}
}

func saveApproved(t *testing.T, led *ledger.Ledger, ref artifact.Ref, when time.Time) {
	t.Helper()
	if err := led.Save(ledger.Record{
		Time:     when,
		Evidence: policy.Evidence{Ref: ref},
		Decision: policy.Decision{Verdict: policy.Approved, Reasons: []string{"ok"}},
	}); err != nil {
		t.Fatal(err)
	}
}

func osvServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func runRecheck(t *testing.T, home string, srv *httptest.Server, extra []string) (int, string, error) {
	t.Helper()
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	args := append([]string{"recheck"}, extra...)
	code, runErr := run(args)
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	io.Copy(&buf, r)
	r.Close()
	_ = home
	return code, buf.String(), runErr
}
