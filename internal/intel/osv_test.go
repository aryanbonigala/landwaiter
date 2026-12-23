package intel

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

func npmRef() artifact.Ref {
	return artifact.Ref{Kind: artifact.NPM, Name: "left-pad", Version: "1.0.0", Source: "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
		Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
}

func osvAt(t *testing.T, h http.HandlerFunc) *OSV {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &OSV{URL: srv.URL, Client: srv.Client(), TTL: time.Hour}
}

func TestMALIdentifiersAreMalicious(t *testing.T) {
	o := osvAt(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"vulns":[{"id":"MAL-2026-1"},{"id":"GHSA-xxxx-yyyy-zzzz"},{"id":"CVE-2026-1"},{"id":"MAL-2026-2","withdrawn":"2026-01-01T00:00:00Z"}]}`)
	})
	rep, err := o.Lookup(context.Background(), npmRef())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Malicious) != 1 || rep.Malicious[0] != "MAL-2026-1" {
		t.Fatalf("malicious = %v", rep.Malicious)
	}
	if len(rep.Advisory) != 2 {
		t.Fatalf("advisories = %v", rep.Advisory)
	}
}

func TestNonMALIdentifiersAreNotMalicious(t *testing.T) {
	o := osvAt(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"vulns":[{"id":"GHSA-aaaa-bbbb-cccc"},{"id":"PYSEC-2026-1"},{"id":"mal-2026-1"}]}`)
	})
	rep, err := o.Lookup(context.Background(), npmRef())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Malicious) != 0 {
		t.Fatalf("non MAL- ids treated as malicious: %v", rep.Malicious)
	}
	if len(rep.Advisory) != 3 {
		t.Fatalf("advisories = %v", rep.Advisory)
	}
}

func TestErrorsAreNeverClean(t *testing.T) {
	ref := npmRef()
	cases := map[string]http.HandlerFunc{
		"http 500": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"http 503": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"http 404": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"bad json": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{") },
		"truncated json": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"vulns":[{"id":"MAL-1"}`)
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			o := osvAt(t, h)
			rep, err := o.query(context.Background(), ref)
			if err == nil || rep != nil {
				t.Fatalf("query treated failure as a result: %+v %v", rep, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			rep, err = o.Lookup(ctx, ref)
			if err == nil || rep != nil {
				t.Fatalf("Lookup treated failure as clean: %+v %v", rep, err)
			}
		})
	}
}

func TestTimeoutIsNeverClean(t *testing.T) {
	unblock := make(chan struct{})
	o := osvAt(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-unblock:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(unblock) })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	rep, err := o.query(ctx, npmRef())
	if err == nil || rep != nil {
		t.Fatalf("timeout treated as a result: %+v %v", rep, err)
	}
	rep, err = o.Lookup(ctx, npmRef())
	if err == nil || rep != nil {
		t.Fatalf("Lookup treated timeout as clean: %+v %v", rep, err)
	}
}

func TestQuerySendsOnlyEcosystemNameVersion(t *testing.T) {
	var got map[string]any
	var raw []byte
	o := osvAt(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s", r.Method)
		}
		raw, _ = io.ReadAll(r.Body)
		json.Unmarshal(raw, &got)
		io.WriteString(w, "{}")
	})
	ref := npmRef()
	if _, err := o.Lookup(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("query keys %v body %s", got, raw)
	}
	if got["version"] != ref.Version {
		t.Fatalf("version %v", got["version"])
	}
	pkg, _ := got["package"].(map[string]any)
	if len(pkg) != 2 || pkg["name"] != ref.Name || pkg["ecosystem"] != "npm" {
		t.Fatalf("package %v", pkg)
	}
	body := string(raw)
	for _, leak := range []string{ref.Digest, ref.Source, "sha256", "left-pad-1.0.0.tgz"} {
		if strings.Contains(body, leak) {
			t.Fatalf("query leaked %q: %s", leak, raw)
		}
	}
}

func TestCacheAvoidsASecondRequest(t *testing.T) {
	var n atomic.Int32
	o := osvAt(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{"vulns":[{"id":"GHSA-1"}]}`)
	})
	ref := npmRef()
	first, err := o.Lookup(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	second, err := o.Lookup(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if n.Load() != 1 {
		t.Fatalf("cache missed: %d requests", n.Load())
	}
	if first != second {
		t.Fatal("cache returned a different report")
	}
	other := ref
	other.Version = "1.0.1"
	if _, err := o.Lookup(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 2 {
		t.Fatalf("different version reused cache: %d requests", n.Load())
	}
}
