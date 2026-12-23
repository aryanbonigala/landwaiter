package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

func sampleRecord(findings ...analyze.Finding) *ledger.Record {
	return &ledger.Record{
		Decision: policy.Decision{Verdict: policy.Review, Reasons: []string{"needs review"}},
		Evidence: policy.Evidence{
			Ref:     artifact.Ref{Kind: artifact.File, Source: "pkg.tgz", Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Size: 12},
			Static:  analyze.Result{Findings: findings, Coverage: analyze.Coverage{Files: 1, Inspected: 1}},
			Skipped: []string{"malware intelligence (offline scan)"},
		},
	}
}

func TestSARIFIsValidAndHasOneResultPerFinding(t *testing.T) {
	rec := sampleRecord(
		analyze.Finding{Rule: "exfil.install", Title: "install collects credentials", Category: "credential-access",
			Severity: analyze.Critical, Confidence: analyze.Correlated, Basis: "observed", Path: "package/setup.js", Line: 4, Excerpt: "fetch(x)"},
		analyze.Finding{Rule: "hidden.bidi", Title: "bidirectional controls", Category: "concealment",
			Severity: analyze.High, Confidence: analyze.Structural, Basis: "observed", Path: "a.js", Line: 1},
		analyze.Finding{Rule: "exfil.install", Title: "install collects credentials", Category: "credential-access",
			Severity: analyze.Medium, Confidence: analyze.Heuristic, Basis: "inferred"},
	)
	var buf bytes.Buffer
	if err := printRecord(&buf, rec, false, true); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(buf.Bytes()) {
		t.Fatalf("SARIF is not JSON: %s", buf.Bytes())
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version %v", doc["version"])
	}
	runs, _ := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs %v", doc["runs"])
	}
	run, _ := runs[0].(map[string]any)
	results, _ := run["results"].([]any)
	if len(results) != 3 {
		t.Fatalf("got %d results, want one per finding", len(results))
	}
}

func TestHumanReportDoesNotPrintRawEscapes(t *testing.T) {
	esc := "\x1b[31mPWNED\x1b[0m\x1b]0;title\x07"
	rec := sampleRecord(analyze.Finding{
		Rule: "exfil.install", Title: "install collects credentials", Category: "credential-access",
		Severity: analyze.High, Confidence: analyze.Heuristic, Basis: "observed",
		Path: "pkg/" + esc + ".js", Line: 2, Excerpt: "console.log('" + esc + "')",
		Fix: "review " + esc,
	})
	rec.Evidence.Ref.Source = "file-" + esc + ".tgz"
	rec.Evidence.Ref.Name = "name" + esc
	rec.Evidence.Ref.Version = "1.0.0"
	rec.Evidence.Static.Coverage.Gaps = []string{"gap " + esc}

	var buf bytes.Buffer
	if err := printRecord(&buf, rec, false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Fatalf("human report printed raw terminal escapes:\n%q", out)
	}
	if strings.Contains(out, esc) {
		t.Fatalf("human report printed the raw escape sequence:\n%q", out)
	}
}
