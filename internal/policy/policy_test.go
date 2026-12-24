package policy

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/intel"
)

func ev(f func(*Evidence)) Evidence {
	e := Evidence{Ref: artifact.Ref{Kind: artifact.NPM, Digest: "sha256:a"}, Intel: &intel.Report{}}
	f(&e)
	return e
}

func finding(s analyze.Severity) []analyze.Finding {
	return []analyze.Finding{{Title: "t", Severity: s}}
}

func TestEvaluate(t *testing.T) {
	p := Default()
	human := &HumanDecision{Digest: "sha256:a"}
	for name, tc := range map[string]struct {
		e    Evidence
		want Verdict
	}{
		"clean":                    {ev(func(*Evidence) {}), Approved},
		"medium is reported only":  {ev(func(e *Evidence) { e.Static.Findings = finding(analyze.Medium) }), Approved},
		"high":                     {ev(func(e *Evidence) { e.Static.Findings = finding(analyze.High) }), Review},
		"critical":                 {ev(func(e *Evidence) { e.Static.Findings = finding(analyze.Critical) }), Blocked},
		"failure":                  {ev(func(e *Evidence) { e.Failures = []string{"x"} }), Failed},
		"failure with critical":    {ev(func(e *Evidence) { e.Failures = []string{"x"}; e.Static.Findings = finding(analyze.Critical) }), Blocked},
		"known malware":            {ev(func(e *Evidence) { e.Intel.Malicious = []string{"MAL-1"} }), Blocked},
		"malware despite approval": {ev(func(e *Evidence) { e.Intel.Malicious = []string{"MAL-1"}; e.Human = human }), Blocked},
		"approval":                 {ev(func(e *Evidence) { e.Static.Findings = finding(analyze.Critical); e.Human = human }), Approved},
		"approval for other bytes": {ev(func(e *Evidence) {
			e.Static.Findings = finding(analyze.High)
			e.Human = &HumanDecision{Digest: "sha256:b"}
		}), Review},
		"observed medium":            {ev(func(e *Evidence) { e.Observed = finding(analyze.Medium) }), Approved},
		"observed high":              {ev(func(e *Evidence) { e.Observed = finding(analyze.High) }), Review},
		"observed critical":          {ev(func(e *Evidence) { e.Observed = finding(analyze.Critical) }), Blocked},
		"observed but approved":      {ev(func(e *Evidence) { e.Observed = finding(analyze.Critical); e.Human = human }), Approved},
		"opaque":                     {ev(func(e *Evidence) { e.Opaque = true }), Review},
		"fresh with install code":    {ev(func(e *Evidence) { e.AgeHours = 1; e.Static.RunsOnInstall = true }), Review},
		"fresh without install code": {ev(func(e *Evidence) { e.AgeHours = 1 }), Approved},
	} {
		t.Run(name, func(t *testing.T) {
			if d := p.Evaluate(tc.e); d.Verdict != tc.want {
				t.Fatalf("got %v, want %v", d, tc.want)
			}
		})
	}
}

// TestMonotonic: more bad evidence never improves a verdict.
func TestMonotonic(t *testing.T) {
	rank := map[Verdict]int{Approved: 0, Review: 1, Failed: 2, Blocked: 3}
	p := Default()
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		e := ev(func(e *Evidence) {
			e.Opaque, e.Static.RunsOnInstall, e.AgeHours = r.IntN(2) == 0, r.IntN(2) == 0, float64(r.IntN(100))
			if r.IntN(3) == 0 {
				e.Failures = []string{"f"}
			}
			for range r.IntN(4) {
				e.Static.Findings = append(e.Static.Findings, finding(analyze.Severity(r.IntN(5)))...)
			}
		})
		before := p.Evaluate(e).Verdict
		switch r.IntN(4) {
		case 3:
			e.Observed = append(e.Observed, finding(analyze.Severity(r.IntN(5)))...)
		case 0:
			e.Static.Findings = append(e.Static.Findings, finding(analyze.Severity(r.IntN(5)))...)
		case 1:
			e.Failures = append(e.Failures, "g")
		case 2:
			e.Intel = &intel.Report{Malicious: []string{"MAL-1"}}
		}
		if after := p.Evaluate(e).Verdict; rank[after] < rank[before] {
			t.Fatalf("verdict improved from %s to %s with worse evidence", before, after)
		}
	}
}

func TestLoadRejectsMistakes(t *testing.T) {
	for _, s := range []string{`{"intel_requird":false}`, `{"trusted_sources":["github.com"]}`, `{"trusted_sources":["github.com/me"]}`, `{`} {
		f := filepath.Join(t.TempDir(), "p.json")
		os.WriteFile(f, []byte(s), 0o600)
		if _, err := Load(f); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestRecheckDefaultsOn(t *testing.T) {
	if !Default().Recheck {
		t.Fatal("default policy has recheck off")
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	p, err := Load(missing)
	if err != nil || !p.Recheck {
		t.Fatalf("missing file: %+v %v", p, err)
	}
	f := filepath.Join(t.TempDir(), "p.json")
	if err := os.WriteFile(f, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = Load(f)
	if err != nil || !p.Recheck {
		t.Fatalf("empty policy: %+v %v", p, err)
	}
	if err := os.WriteFile(f, []byte(`{"recheck":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = Load(f)
	if err != nil || p.Recheck {
		t.Fatalf("recheck false: %+v %v", p, err)
	}
}

func TestTrusts(t *testing.T) {
	p := Policy{TrustedSources: []string{"github.com/me/"}}
	for path, want := range map[string]bool{"/me/repo": true, "/ME/repo": true, "/me-too/repo": false, "/other/me/": false, "/me/../evil/x": false, "/me/%2e%2e/evil": false} {
		if got := p.Trusts("github.com", path); got != want {
			t.Errorf("Trusts(%q) = %v", path, got)
		}
	}
}
