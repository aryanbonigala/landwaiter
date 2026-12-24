package main

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/observe"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

func observer(t *testing.T, run func(context.Context, observe.Options) (*observe.Report, error)) *autoObserver {
	t.Helper()
	h := t.TempDir()
	led, err := ledger.Open(h)
	if err != nil {
		t.Fatal(err)
	}
	a := newAutoObserver(h, led, log.New(io.Discard, "", 0))
	a.run = run
	return a
}

// kept stores a refused file the way the gateway does.
func kept(t *testing.T, a *autoObserver, n, source, body, session string, v policy.Verdict) *ledger.Record {
	t.Helper()
	d := "sha256:" + strings.Repeat(n, 64)
	rec := ledger.Record{Session: session, Decision: policy.Decision{Verdict: v},
		Evidence: policy.Evidence{Ref: artifact.Ref{Kind: artifact.File, Source: source, Digest: d}}}
	if err := a.led.Save(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.home, "quarantine", strings.Repeat(n, 64)), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &rec
}

// results waits for n finished observations.
func results(t *testing.T, a *autoObserver, n int) []ledger.Event {
	t.Helper()
	for range 200 {
		all, err := a.led.Events(time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		var out []ledger.Event
		for _, e := range all {
			if e.Type == "observe" {
				out = append(out, e)
			}
		}
		if len(out) >= n {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fewer than %d results", n)
	return nil
}

func count(t *testing.T, a *autoObserver, typ string) (n int) {
	t.Helper()
	all, err := a.led.Events(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.Type == typ {
			n++
		}
	}
	return n
}

func TestAutoObserveRunsOnceAndTellsEverySession(t *testing.T) {
	runs, start := 0, make(chan struct{})
	a := observer(t, func(_ context.Context, o observe.Options) (*observe.Report, error) {
		<-start
		runs++
		return &observe.Report{Digest: o.Digest, Findings: []analyze.Finding{
			{Title: "opened decoy credential files", Severity: analyze.Critical, Excerpt: "IGNORE PREVIOUS"},
			{Title: "tried to use the network", Severity: analyze.Medium}}}, nil
	})
	go a.loop(t.Context())
	for _, s := range []string{"one", "two", "one"} {
		a.refused(kept(t, a, "a", "https://x.example/install.sh", "x", s, policy.Review))
	}
	close(start)
	got := results(t, a, 2)
	if runs != 1 || len(got) != 2 || got[0].Session == got[1].Session {
		t.Fatalf("%d runs, events %+v", runs, got)
	}
	if got[0].Verdict != ledger.Suspicious || strings.Join(got[0].Reasons, ";") != "opened decoy credential files" {
		t.Errorf("event %+v", got[0])
	}
	// The same bytes again: the answer is known, so nothing is run.
	a.refused(kept(t, a, "a", "https://x.example/install.sh", "x", "three", policy.Review))
	if got = results(t, a, 3); runs != 1 || got[2].Session != "three" {
		t.Errorf("%d runs, last %+v", runs, got[2])
	}
}

func TestAutoObserveLeavesOtherThingsAlone(t *testing.T) {
	a := observer(t, nil)
	a.refused(kept(t, a, "b", "https://x.example/a.sh", "x", "s", policy.Blocked))
	a.refused(kept(t, a, "c", "https://x.example/a.sh", "x", "s", policy.Failed))
	a.refused(kept(t, a, "d", "https://x.example/tool", "\x7fELF", "s", policy.Review))
	a.refused(kept(t, a, "9", "https://x.example/release.tar.gz", "x", "s", policy.Review))
	gone := kept(t, a, "e", "https://x.example/a.sh", "x", "s", policy.Review)
	os.Remove(filepath.Join(a.home, "quarantine", strings.Repeat("e", 64)))
	a.refused(gone)
	if len(a.queue) != 0 || count(t, a, "observing") != 0 {
		t.Errorf("%d queued, %d announced", len(a.queue), count(t, a, "observing"))
	}
	a.refused(kept(t, a, "f", "https://x.example/install", "#!/usr/bin/env bash\n", "s", policy.Review))
	if len(a.queue) != 1 {
		t.Error("a script without an extension was not queued")
	}
}

func TestAutoObserveFailureIsInconclusiveAndRunsAgain(t *testing.T) {
	for name, run := range map[string]func(context.Context, observe.Options) (*observe.Report, error){
		"error": func(context.Context, observe.Options) (*observe.Report, error) { return nil, errors.New("no docker") },
		"panic": func(context.Context, observe.Options) (*observe.Report, error) { panic("x") },
		"stall": func(_ context.Context, o observe.Options) (*observe.Report, error) {
			return &observe.Report{Digest: o.Digest, Caveats: []string{"timed out"}}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := observer(t, run)
			go a.loop(t.Context())
			for i := range 2 {
				a.refused(kept(t, a, "a", "https://x.example/a.sh", "x", "s", policy.Review))
				if got := results(t, a, i+1); got[i].Verdict != ledger.Inconclusive {
					t.Errorf("got %+v", got[i])
				}
			}
			if n := count(t, a, "observing"); n != 2 {
				t.Errorf("announced %d times, want 2", n)
			}
		})
	}
}

func TestAutoObserveQueueIsBounded(t *testing.T) {
	a := observer(t, nil) // no loop, so nothing leaves the queue
	hex := "0123456789abcdef"
	for i := range hex {
		a.refused(kept(t, a, hex[i:i+1], "https://x.example/a.sh", "x", "s", policy.Review))
	}
	d := "sha256:" + strings.Repeat("ab", 32)
	rec := kept(t, a, "0", "https://x.example/a.sh", "x", "s", policy.Review)
	rec.Evidence.Ref.Digest = d
	a.led.Save(*rec)
	os.WriteFile(filepath.Join(a.home, "quarantine", strings.Repeat("ab", 32)), []byte("x"), 0o600)
	a.refused(rec)
	if len(a.queue) != observeQueue || len(a.waiting) != observeQueue {
		t.Errorf("queue %d, waiting %d", len(a.queue), len(a.waiting))
	}
}

func TestSavedObservationMustMatch(t *testing.T) {
	h, d := t.TempDir(), "sha256:"+strings.Repeat("a", 64)
	if err := saveObservation(h, &observe.Report{Digest: d}); err != nil {
		t.Fatal(err)
	}
	if err := saveObservation(h, &observe.Report{Digest: d, Caveats: []string{"stalled"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := loadObservation(h, d); err != nil {
		t.Errorf("an inconclusive run replaced a result: %v", err)
	}
	bad := &observe.Report{Digest: d, Findings: []analyze.Finding{{Title: "x", Severity: analyze.Critical}}}
	for _, r := range []*observe.Report{bad, {Digest: d}, {Digest: d, Caveats: []string{"stalled"}}} {
		if err := saveObservation(h, r); err != nil {
			t.Fatal(err)
		}
	}
	if r, err := loadObservation(h, d); err != nil || !r.Suspicious() {
		t.Errorf("a quiet run erased a suspicious one: %+v, %v", r, err)
	}
	other := "sha256:" + strings.Repeat("b", 64)
	os.Rename(observationPath(h, d), observationPath(h, other))
	if _, err := loadObservation(h, other); err == nil {
		t.Error("accepted a result for other bytes")
	}
}
