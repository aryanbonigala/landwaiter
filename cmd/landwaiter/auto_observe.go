package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/observe"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

const (
	observeStep  = 45 * time.Second
	observeLimit = 10 * time.Minute // for one item, dependencies included
	observeQueue = 16
)

// autoObserver runs items that need review in the sandbox, one at a time. The
// download was already refused, so nobody waits for it, and no result lifts
// the refusal.
type autoObserver struct {
	home  string
	led   *ledger.Ledger
	log   *log.Logger
	run   func(context.Context, observe.Options) (*observe.Report, error)
	queue chan job
	done  chan struct{}

	mu      sync.Mutex
	waiting map[string][]string // digest to the sessions to tell
	trials  map[string]*trial   // by digest, while they run
	slots   chan struct{}
	running sync.WaitGroup
}

// trial is a sandbox run that a client waits for.
type trial struct {
	done   chan struct{}
	report *observe.Report
	err    error
}

type job struct {
	digest, label string
	opts          observe.Options
}

func newAutoObserver(h string, led *ledger.Ledger, lg *log.Logger) *autoObserver {
	return &autoObserver{home: h, led: led, log: lg, run: observe.Run, queue: make(chan job, observeQueue), done: make(chan struct{}), waiting: map[string][]string{},
		trials: map[string]*trial{}, slots: make(chan struct{}, 2)}
}

// refused is called after a download was refused and its file was kept.
func (a *autoObserver) refused(rec *ledger.Record) {
	if rec.Decision.Verdict != policy.Review {
		return
	}
	d := rec.Evidence.Ref.Digest
	o := observe.Options{Home: a.home, Gateway: gatewayImage, Step: observeStep, Log: io.Discard, EnvFor: proxyEnv}
	label, err := observeTarget(a.led, d, &o)
	if err != nil || !runnable(rec.Evidence.Ref.Kind, o.Kind) {
		return
	}
	if r, err := loadObservation(a.home, d); err == nil {
		a.tell(observationEvent(r, label), rec.Session)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.waiting[d]; !ok {
		select {
		case a.queue <- job{d, label, o}:
		default:
			a.log.Printf("observe: too many items are waiting, so %s was not run", d)
			return
		}
	}
	if !slices.Contains(a.waiting[d], rec.Session) {
		a.waiting[d] = append(a.waiting[d], rec.Session)
	}
	a.tell(ledger.Event{Type: "observing", Label: label, Digest: d}, rec.Session)
}

// installs returns a gateway hook that runs a file before it is approved.
// Package managers give up on a silent download and ask again, so the run
// belongs to the gateway and not to the request that started it.
func (a *autoObserver) installs(service context.Context) func(context.Context, artifact.Ref, string) ([]analyze.Finding, error) {
	return func(ctx context.Context, ref artifact.Ref, file string) ([]analyze.Finding, error) {
		o := observe.Options{Home: a.home, Gateway: gatewayImage, Step: observeStep, Log: io.Discard, EnvFor: proxyEnv}
		if err := refTarget(ref, file, &o); err != nil {
			return nil, err
		}
		if !runnable(ref.Kind, o.Kind) {
			return nil, nil
		}
		if s, err := readObservation(a.home, ref.Digest); err == nil && s.Sandbox == observe.Version() {
			return s.Report.Findings, nil
		}
		t, err := a.start(service, o)
		if err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.done:
		}
		if t.err != nil {
			return nil, t.err
		}
		return t.report.Findings, nil
	}
}

// start begins a trial, or joins the one that is running for the same bytes.
func (a *autoObserver) start(service context.Context, o observe.Options) (*trial, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if t, ok := a.trials[o.Digest]; ok {
		return t, nil
	}
	// The request's own file goes away with the request.
	held := filepath.Join(a.home, "tmp", "trial-"+strings.TrimPrefix(o.Digest, "sha256:"))
	os.Remove(held)
	if err := os.Link(o.File, held); err != nil {
		return nil, err
	}
	o.File = held
	t := &trial{done: make(chan struct{}), err: errors.New("the sandbox run crashed")}
	a.trials[o.Digest] = t
	a.running.Add(1)
	go func() {
		defer a.running.Done()
		defer func() {
			if p := recover(); p != nil {
				a.log.Printf("observe: panic while running %s", o.Digest)
			}
			os.Remove(held)
			a.mu.Lock()
			delete(a.trials, o.Digest)
			a.mu.Unlock()
			close(t.done)
		}()
		select {
		case a.slots <- struct{}{}:
			defer func() { <-a.slots }()
		case <-service.Done():
			t.err = service.Err()
			return
		}
		ctx, cancel := context.WithTimeout(service, observeLimit)
		defer cancel()
		r, err := a.run(ctx, o)
		if errors.Is(err, observe.ErrNeeds) {
			// Common for honest packages, such as those for another system.
			a.log.Printf("observe %s: %v", o.Digest, err)
			r, err = &observe.Report{Subject: o.Name, Digest: o.Digest, Caveats: []string{"what it needs could not be installed in the sandbox, so it was not run"}}, nil
		}
		if err == nil {
			err = saveObservation(a.home, r)
		}
		t.report, t.err = r, err
	}()
	return t, nil
}

// runnable leaves out repositories, programs, and archives that are not known
// to be packages.
func runnable(ref artifact.Kind, k observe.Kind) bool {
	return k == observe.Script || k != "" && (ref == artifact.NPM || ref == artifact.PyPI)
}

// busy reports whether a sandbox run is under way or waits, so that somebody expects
// its result.
func (a *autoObserver) busy() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.waiting)+len(a.trials) > 0
}

func (a *autoObserver) tell(e ledger.Event, session string) {
	e.Session = session
	if err := a.led.Log(e); err != nil {
		a.log.Printf("observe: %v", err)
	}
}

// loop works through the queue until ctx ends.
func (a *autoObserver) loop(ctx context.Context) {
	defer func() {
		a.running.Wait()
		close(a.done)
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-a.queue:
			ev := a.observe(ctx, j)
			if ctx.Err() != nil {
				return
			}
			a.mu.Lock()
			sessions := a.waiting[j.digest]
			delete(a.waiting, j.digest)
			a.mu.Unlock()
			for _, s := range sessions {
				a.tell(ev, s)
			}
		}
	}
}

func (a *autoObserver) observe(ctx context.Context, j job) (ev ledger.Event) {
	ev = ledger.Event{Type: "observe", Verdict: ledger.Inconclusive, Label: j.label, Digest: j.digest}
	defer func() {
		if recover() != nil {
			a.log.Printf("observe: panic while running %s", j.digest)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, observeLimit)
	defer cancel()
	r, err := a.run(ctx, j.opts)
	if err != nil {
		a.log.Printf("observe %s: %v", j.digest, err)
		return ev
	}
	if err := saveObservation(a.home, r); err != nil {
		a.log.Printf("observe: %v", err)
	}
	return observationEvent(r, j.label)
}

// observationEvent describes a result in landwaiter's own words only.
func observationEvent(r *observe.Report, label string) ledger.Event {
	ev := ledger.Event{Type: "observe", Verdict: ledger.NothingSeen, Label: label, Digest: r.Digest}
	switch {
	case r.Suspicious():
		ev.Verdict = ledger.Suspicious
	case !r.Conclusive():
		ev.Verdict = ledger.Inconclusive
	}
	for _, f := range r.Findings {
		if (f.Severity >= analyze.High || ev.Verdict != ledger.Suspicious) && !slices.Contains(ev.Reasons, f.Title) {
			ev.Reasons = append(ev.Reasons, f.Title)
		}
	}
	return ev
}

type savedObservation struct {
	Sandbox string          `json:"sandbox"`
	Report  *observe.Report `json:"report"`
}

func observationPath(h, digest string) string {
	return filepath.Join(h, "observations", strings.TrimPrefix(digest, "sha256:")+".json")
}

// saveObservation keeps the result that says most. Software can behave on a
// second run, so nothing replaces a suspicious result except another one, or a
// run under newer rules.
func saveObservation(h string, r *observe.Report) error {
	p := observationPath(h, r.Digest)
	if old, err := readObservation(h, r.Digest); err == nil && old.Sandbox == observe.Version() && rank(old.Report) > rank(r) {
		return nil
	}
	if err := private.MkdirAll(filepath.Dir(p)); err != nil {
		return err
	}
	b, err := json.MarshalIndent(savedObservation{observe.Version(), r}, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "w-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func rank(r *observe.Report) int {
	switch {
	case r.Suspicious():
		return 2
	case r.Conclusive():
		return 1
	}
	return 0
}

func readObservation(h, digest string) (*savedObservation, error) {
	if !ledger.ValidDigest(digest) || !strings.HasPrefix(digest, "sha256:") {
		return nil, errors.New("not a file digest")
	}
	b, err := os.ReadFile(observationPath(h, digest))
	if err != nil {
		return nil, err
	}
	var s savedObservation
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Report == nil || s.Report.Digest != digest {
		return nil, errors.New("saved observation is for something else")
	}
	return &s, nil
}

// loadObservation returns a result that is still good enough to repeat.
func loadObservation(h, digest string) (*observe.Report, error) {
	s, err := readObservation(h, digest)
	if err != nil {
		return nil, err
	}
	if s.Sandbox != observe.Version() || !s.Report.Suspicious() && !s.Report.Conclusive() {
		return nil, errors.New("saved observation is out of date or inconclusive")
	}
	return s.Report, nil
}
