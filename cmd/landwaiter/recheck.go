package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/intel"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

const recheckNote = "Landwaiter knows what was downloaded, not where it is installed."

// osvQueryURL is the intelligence endpoint. Tests replace it.
var osvQueryURL = intel.DefaultURL

type givenPkg struct {
	Ref      artifact.Ref
	Approved time.Time
}

type recheckHit struct {
	Label      string    `json:"label"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	Digest     string    `json:"digest"`
	Approved   time.Time `json:"approved"`
	Advisories []string  `json:"advisories,omitempty"`
}

type recheckReport struct {
	Note       string       `json:"note"`
	Malicious  []recheckHit `json:"malicious"`
	NotChecked []recheckHit `json:"not_checked"`
	NotCovered int          `json:"not_covered"`
	Checked    int          `json:"checked"`
}

// recheck exits with 0 if every package was checked and none is known malware,
// 1 if any is, and 2 if the answer is incomplete for any reason.
func recheck(h string, args []string) (int, error) {
	fs := flag.NewFlagSet("recheck", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the result as JSON")
	fs.Parse(args)
	if fs.NArg() != 0 {
		return 2, fmt.Errorf("usage: landwaiter recheck [--json]")
	}
	osv := &intel.OSV{URL: osvQueryURL, Client: &http.Client{Timeout: 15 * time.Second}, TTL: 0}
	rep, err := doRecheck(context.Background(), h, osv)
	if err != nil {
		return 2, err
	}
	if err := printRecheck(os.Stdout, rep, *asJSON); err != nil {
		return 2, err
	}
	if len(rep.NotChecked) == 0 {
		if err := saveLastComplete(h, time.Now().UTC()); err != nil {
			return 2, err
		}
	}
	switch {
	case len(rep.Malicious) > 0:
		return 1, nil
	case len(rep.NotChecked) > 0:
		return 2, nil
	}
	return 0, nil
}

// doRecheck looks up packages this machine has been given and records newly
// reported malware. It is the work behind both the command and the background
// run. A lookup failure is reported in NotChecked, not as a Go error.
func doRecheck(ctx context.Context, h string, osv *intel.OSV) (recheckReport, error) {
	led, err := ledger.Open(h)
	if err != nil {
		return recheckReport{}, err
	}
	given, notCovered, logged, err := approvedPackages(led)
	if err != nil {
		return recheckReport{}, err
	}
	rep, err := lookupGiven(ctx, osv, given)
	if err != nil {
		return recheckReport{}, err
	}
	rep.Note = recheckNote
	rep.NotCovered = notCovered
	if err := recordNewMalware(led, logged, rep.Malicious); err != nil {
		return recheckReport{}, err
	}
	return rep, nil
}

// approvedPackages reads the event log and not the records, because a record
// keeps only the latest name for the same bytes and may have been deleted.
func approvedPackages(led *ledger.Ledger) (given []givenPkg, notCovered int, logged map[string]bool, err error) {
	events, err := led.Events(time.Time{})
	if err != nil {
		return nil, 0, nil, err
	}
	first := map[string]time.Time{}
	logged = map[string]bool{}
	for _, e := range events {
		id := e.Digest + " " + e.Label
		if e.Type == "recheck" {
			logged[id] = true
		}
		if e.Type != "decision" || e.Verdict != policy.Approved {
			continue
		}
		if t, seen := first[id]; seen {
			if e.Time.Before(t) {
				first[id] = e.Time
			}
			continue
		}
		first[id] = e.Time
	}
	for id, when := range first {
		digest, label, _ := strings.Cut(id, " ")
		ref := parseLabel(label)
		ref.Digest = digest
		if !intel.Supports(ref) {
			notCovered++
			continue
		}
		given = append(given, givenPkg{Ref: ref, Approved: when})
	}
	slices.SortFunc(given, func(a, b givenPkg) int {
		return strings.Compare(a.Ref.Label()+a.Ref.Digest, b.Ref.Label()+b.Ref.Digest)
	})
	return given, notCovered, logged, nil
}

// parseLabel reverses artifact.Ref.Label for packages.
func parseLabel(label string) artifact.Ref {
	kind, rest, _ := strings.Cut(label, ":")
	i := strings.LastIndex(rest, "@")
	if i <= 0 {
		return artifact.Ref{Source: label}
	}
	return artifact.Ref{Kind: artifact.Kind(kind), Name: rest[:i], Version: rest[i+1:]}
}

func lookupKey(ref artifact.Ref) string {
	return string(ref.Kind) + "\x00" + ref.Name + "\x00" + ref.Version
}

func lookupGiven(ctx context.Context, osv *intel.OSV, given []givenPkg) (recheckReport, error) {
	type keyRef struct {
		key string
		ref artifact.Ref
	}
	var keys []keyRef
	seen := map[string]bool{}
	for _, g := range given {
		k := lookupKey(g.Ref)
		if seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, keyRef{k, g.Ref})
	}
	type outcome struct {
		rep *intel.Report
		err error
	}
	results := make([]outcome, len(keys))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Add(1)
		go func(i int, ref artifact.Ref) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rep, err := osv.Lookup(ctx, ref)
			results[i] = outcome{rep, err}
		}(i, k.ref)
	}
	wg.Wait()

	byKey := map[string]outcome{}
	for i, k := range keys {
		byKey[k.key] = results[i]
	}
	var out recheckReport
	for _, g := range given {
		hit := recheckHit{Label: g.Ref.Label(), Kind: string(g.Ref.Kind), Name: g.Ref.Name, Version: g.Ref.Version, Digest: g.Ref.Digest, Approved: g.Approved}
		o := byKey[lookupKey(g.Ref)]
		if o.err != nil || o.rep == nil {
			out.NotChecked = append(out.NotChecked, hit)
			continue
		}
		out.Checked++
		if len(o.rep.Malicious) > 0 {
			hit.Advisories = o.rep.Malicious
			out.Malicious = append(out.Malicious, hit)
		}
	}
	return out, nil
}

func recordNewMalware(led *ledger.Ledger, logged map[string]bool, hits []recheckHit) error {
	for _, h := range hits {
		if logged[h.Digest+" "+h.Label] {
			continue
		}
		if err := led.Log(ledger.Event{
			Type:    "recheck",
			Verdict: policy.Blocked,
			Label:   h.Label,
			Digest:  h.Digest,
			Reasons: []string{"known malicious package: " + clean(strings.Join(h.Advisories, ", ")) + " (osv.dev)"},
		}); err != nil {
			return err
		}
		logged[h.Digest+" "+h.Label] = true
	}
	return nil
}

func printRecheck(w io.Writer, r recheckReport, asJSON bool) error {
	if asJSON {
		if r.Malicious == nil {
			r.Malicious = []recheckHit{}
		}
		if r.NotChecked == nil {
			r.NotChecked = []recheckHit{}
		}
		return jsonOut(w, r)
	}
	fmt.Fprintln(w, recheckNote)
	fmt.Fprintf(w, "Checked %d package version(s) that this machine was given.\n", r.Checked)
	for _, h := range r.Malicious {
		fmt.Fprintf(w, "\nMALICIOUS  %s\n", clean(h.Label))
		fmt.Fprintf(w, "           approved  %s\n", h.Approved.Local().Format("2006-01-02 15:04:05"))
		fmt.Fprintf(w, "           digest    %s\n", h.Digest)
		fmt.Fprintf(w, "           advisory  %s\n", clean(strings.Join(h.Advisories, ", ")))
	}
	for _, h := range r.NotChecked {
		fmt.Fprintf(w, "\nnot checked  %s\n", clean(h.Label))
		fmt.Fprintf(w, "             digest  %s\n", h.Digest)
	}
	fmt.Fprintf(w, "\n%d git repositories, URLs or files were not covered.\n", r.NotCovered)
	if len(r.Malicious) == 0 && len(r.NotChecked) == 0 {
		fmt.Fprintln(w, "None of the checked packages is now known malware.")
	}
	fmt.Fprintln(w, "A clean result means OSV had no malware report, not that the package is safe.")
	return nil
}
