package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

func clean(s string) string { return analyze.Clean(s, 200) }

func guessKind(name string) artifact.Kind {
	switch {
	case strings.HasSuffix(name, ".whl"):
		return artifact.PyPI
	case strings.HasSuffix(name, ".crate"):
		return artifact.Crate
	}
	return artifact.File
}

// scanFile analyses a local file without any network access.
func scanFile(name string, kind artifact.Kind, hosts ...string) (*ledger.Record, error) {
	start := time.Now()
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		kind = guessKind(name)
	}
	ref := artifact.Ref{Kind: kind, Source: filepath.Base(name), Digest: "sha256:" + hex.EncodeToString(h.Sum(nil)), Size: n}
	c := artifact.Open(f, n, filepath.Base(name), artifact.DefaultLimits)
	ev := policy.Evidence{Ref: ref, Static: analyze.Run(ref, c, hosts...), Opaque: c.Opaque && kind == artifact.File,
		Skipped: []string{"malware intelligence (offline scan)", "behavioural sandbox execution"}}
	if ev.Static.Incomplete {
		ev.Failures = append(ev.Failures, "static analysis did not finish")
	}
	if c.Failed {
		ev.Failures = []string{"artifact could not be read completely"}
	}
	return &ledger.Record{Time: time.Now().UTC(), Evidence: ev, Decision: policy.Default().Evaluate(ev), Millis: time.Since(start).Milliseconds()}, nil
}

func printRecord(w io.Writer, r *ledger.Record, asJSON, sarif bool) error {
	if asJSON {
		return jsonOut(w, r)
	}
	if sarif {
		return jsonOut(w, toSARIF(r))
	}
	ev := r.Evidence
	fmt.Fprintf(w, "%s  %s\n", r.Decision.Verdict, clean(ev.Ref.Label()))
	for _, s := range r.Decision.Reasons {
		fmt.Fprintf(w, "  - %s\n", clean(s))
	}
	fmt.Fprintf(w, "\nSource    %s\nDigest    %s\nSize      %d bytes\n", clean(ev.Ref.Source), ev.Ref.Digest, ev.Ref.Size)
	c := ev.Static.Coverage
	fmt.Fprintf(w, "Coverage  %d of %d files inspected, %d compiled files not analysed\n", c.Inspected, c.Files, c.Binaries)
	for _, part := range []struct {
		what  string
		names []string
	}{{"not analysed, compiled", c.Compiled}, {"gap", c.Gaps}} {
		for i, name := range part.names {
			if i == 5 {
				fmt.Fprintf(w, "          %s: … more; use --json\n", part.what)
				break
			}
			fmt.Fprintf(w, "          %s: %s\n", part.what, analyze.Clean(name, 4000)) // a path and a reason, both cut already, but escapes make them longer
		}
	}
	if c.Binaries > 0 && len(c.Compiled) == 0 {
		fmt.Fprintln(w, "          not analysed, compiled: an older version inspected this and did not record the names")
	}
	switch {
	case ev.Intel == nil:
		fmt.Fprintln(w, "Intel     not checked")
	case len(ev.Intel.Malicious) > 0:
		fmt.Fprintf(w, "Intel     MALICIOUS: %s (%s)\n", clean(strings.Join(ev.Intel.Malicious, ", ")), ev.Intel.Source)
	default:
		fmt.Fprintf(w, "Intel     no malware report, %d known vulnerabilities (%s)\n", len(ev.Intel.Advisory), ev.Intel.Source)
	}
	if ev.Static.RunsOnInstall {
		fmt.Fprintln(w, "Install   runs its own code during installation")
	}
	fs := slices.Clone(ev.Static.Findings)
	slices.SortStableFunc(fs, func(a, b analyze.Finding) int { return int(b.Severity) - int(a.Severity) })
	if len(fs) > 0 {
		fmt.Fprintf(w, "\nFindings (%d). Paths and excerpts are untrusted text from the artifact.\n", len(fs))
	}
	for i, f := range fs {
		if i == 20 {
			fmt.Fprintf(w, "  … %d more; use --json\n", len(fs)-i)
			break
		}
		fmt.Fprintf(w, "\n  %-8s %s\n           %s, %s, %s\n", strings.ToUpper(f.Severity.String()), f.Title, f.Rule, f.Confidence, f.Basis)
		if f.Path != "" {
			fmt.Fprintf(w, "           %s:%d\n", clean(f.Path), f.Line)
		}
		if f.Excerpt != "" {
			fmt.Fprintf(w, "           > %s\n", clean(f.Excerpt))
		}
		for _, n := range f.Also {
			fmt.Fprintf(w, "           together with line %d\n", n)
		}
		if f.Fix != "" {
			fmt.Fprintf(w, "           Fix: %s\n", clean(f.Fix))
		}
	}
	fmt.Fprintf(w, "\nNot performed: %s\n", strings.Join(ev.Skipped, ", "))
	fmt.Fprintln(w, "A clean result means these checks found nothing, not that the artifact is safe.")
	return nil
}

func toSARIF(r *ledger.Record) any {
	type m = map[string]any
	level := func(s analyze.Severity) string {
		switch {
		case s >= analyze.High:
			return "error"
		case s == analyze.Medium:
			return "warning"
		}
		return "note"
	}
	rules, results := []m{}, []m{}
	seen := map[string]bool{}
	for _, f := range r.Evidence.Static.Findings {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			rules = append(rules, m{"id": f.Rule, "shortDescription": m{"text": f.Title}, "properties": m{"category": f.Category}})
		}
		uri := f.Path
		if uri == "" {
			uri = r.Evidence.Ref.Source
		}
		at := func(line int) m {
			return m{"physicalLocation": m{"artifactLocation": m{"uri": uri}, "region": m{"startLine": max(line, 1)}}}
		}
		result := m{"ruleId": f.Rule, "level": level(f.Severity), "message": m{"text": f.Title},
			"locations":  []m{at(f.Line)},
			"properties": m{"severity": f.Severity.String(), "confidence": f.Confidence, "basis": f.Basis}}
		var also []m
		for _, n := range f.Also {
			also = append(also, at(n))
		}
		if also != nil {
			result["relatedLocations"] = also
		}
		results = append(results, result)
	}
	return m{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []m{{"tool": m{"driver": m{"name": "landwaiter", "version": analyze.Version, "rules": rules}}, "results": results,
			"properties": m{"verdict": r.Decision.Verdict, "digest": r.Evidence.Ref.Digest}}}}
}
