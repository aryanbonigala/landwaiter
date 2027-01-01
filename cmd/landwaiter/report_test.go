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
			Severity: analyze.Critical, Confidence: analyze.Correlated, Basis: "observed", Path: "package/setup.js", Line: 4, Excerpt: "fetch(x)",
			Also: []int{7}},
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
	for i, want := range []int{1, 0, 0} {
		result, _ := results[i].(map[string]any)
		if places, _ := result["relatedLocations"].([]any); len(places) != want {
			t.Errorf("result %d has %d further places, want %d", i, len(places), want)
		}
	}
}

func TestReportOfAnOlderVersion(t *testing.T) {
	rec := sampleRecord()
	rec.Evidence.Static.Coverage.Binaries = 2
	var buf bytes.Buffer
	if err := printRecord(&buf, rec, false, false); err != nil || !strings.Contains(buf.String(), "did not record the names") {
		t.Errorf("%v\n%s", err, buf.String())
	}
}

func TestHumanReportDoesNotPrintRawEscapes(t *testing.T) {
	esc := "\x1b[31mPWNED\x1b[0m\x1b]0;title\x07"
	rec := sampleRecord(analyze.Finding{
		Rule: "exfil.install", Title: "install collects credentials", Category: "credential-access",
		Severity: analyze.High, Confidence: analyze.Heuristic, Basis: "observed",
		Path: "pkg/" + esc + ".js", Line: 2, Excerpt: "console.log('" + esc + "')",
		Also: []int{9},
		Fix:  "review " + esc,
	})
	rec.Evidence.Ref.Source = "file-" + esc + ".tgz"
	rec.Evidence.Ref.Name = "name" + esc
	rec.Evidence.Ref.Version = "1.0.0"
	rec.Evidence.Static.Coverage.Gaps = []string{"gap " + esc, "2", "3", "4", "5", "sixth"}
	rec.Evidence.Static.Coverage.Compiled = []string{"bin/" + esc}

	var buf bytes.Buffer
	if err := printRecord(&buf, rec, false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"together with line 9", "compiled: bin/", "gap: … more"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing:\n%q", want, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Fatalf("human report printed raw terminal escapes:\n%q", out)
	}
	if strings.Contains(out, esc) {
		t.Fatalf("human report printed the raw escape sequence:\n%q", out)
	}
}

func TestReportOfLongNames(t *testing.T) {
	long := "package/" + strings.Repeat("node_modules/example-dependency/", 7)
	odd := "data/" + strings.Repeat("\u00a0", 114) + "sample.txt"
	rec := sampleRecord()
	rec.Evidence.Static = analyze.Run(rec.Evidence.Ref, &artifact.Contents{
		Entries: []artifact.Entry{{Path: long + "libexample.so", Binary: true, Exec: true}},
		Gaps: []artifact.Problem{
			{Code: "large-file", Path: long + "one.txt", Detail: "only the start was inspected"},
			{Code: "large-file", Path: odd, Detail: "only the start was inspected"},
			{Code: "large-file", Path: "\xff" + strings.Repeat("\xff", 300), Detail: "only the start was inspected"},
		},
	})
	var buf bytes.Buffer
	if err := printRecord(&buf, rec, false, false); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]int{"compiled: package/node_modules/": 1, "/libexample.so\n": 1, "/one.txt: ": 1, "sample.txt: ": 1, ": only the start was inspected\n": 3} {
		if got := strings.Count(buf.String(), text); got != want {
			t.Errorf("%q is there %d times, want %d:\n%s", text, got, want, buf.String())
		}
	}
}
