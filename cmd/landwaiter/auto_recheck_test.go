package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/policy"
)

func TestAutoRecheckDueShortlyAfterStart(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('a')), time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)

	if d := clk.nextWait(t); d != recheckSoon {
		t.Fatalf("first wait = %v, want %v when no complete run is recorded", d, recheckSoon)
	}
	if n.Load() != 0 {
		t.Fatal("looked up before the short start delay")
	}
	clk.advance(recheckSoon)
	clk.waitLookups(t, &n, 1)
	if n.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", n.Load())
	}
}

func TestAutoRecheckNotDueWaitsRemainingDay(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('b')), time.Now().UTC())
	now := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	if err := saveLastComplete(home, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(now)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)

	want := 23 * time.Hour
	if d := clk.nextWait(t); d != want {
		t.Fatalf("wait = %v, want %v when last complete run was an hour ago", d, want)
	}
	clk.advance(recheckSoon)
	if n.Load() != 0 {
		t.Fatal("rechecked even though the last complete run is less than 24 hours old")
	}
	clk.advance(want - recheckSoon)
	clk.waitLookups(t, &n, 1)
}

func TestAutoRecheckFailedRunRetriedAfterHour(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("maybe", "1.0.0", digest('c')), time.Now().UTC())
	var n atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		if fail.Load() {
			http.Error(w, "nope", http.StatusBadGateway)
			return
		}
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)

	clk.advance(clk.nextWait(t))
	clk.waitLookups(t, &n, 1)
	if d := clk.nextWait(t); d != recheckRetry {
		t.Fatalf("retry wait = %v, want %v", d, recheckRetry)
	}
	if _, err := os.Stat(lastCompletePath(home)); err == nil {
		t.Fatal("failed run was recorded as complete")
	}
	fail.Store(false)
	clk.advance(recheckRetry)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(lastCompletePath(home)); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("successful retry was not recorded as complete")
}

func TestAutoRecheckStateSurvivesRestart(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('d')), time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	now := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	clk := newFakeClock(now)
	ctx, cancel := context.WithCancel(context.Background())
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)
	clk.advance(clk.nextWait(t))
	clk.waitLookups(t, &n, 1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(lastCompletePath(home)); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	clk2 := newFakeClock(now.Add(recheckSoon + time.Hour))
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	startBackgroundRecheck(ctx2, home, policy.Default(), false, clk2, nil)
	if d := clk2.nextWait(t); d != 23*time.Hour {
		t.Fatalf("after restart wait = %v, want 23h from the saved complete run", d)
	}
	if n.Load() != 1 {
		t.Fatalf("lookups after restart = %d, want 1", n.Load())
	}
}

func TestAutoRecheckDisabledByPolicy(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('e')), time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	pol := policy.Default()
	pol.Recheck = false
	clk := newFakeClock(time.Now().UTC())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, pol, false, clk, nil)
	select {
	case d := <-clk.waiting:
		t.Fatalf("disabled policy still scheduled a wait of %v", d)
	case <-time.After(50 * time.Millisecond):
	}
	if n.Load() != 0 {
		t.Fatalf("lookups = %d, want 0 when recheck is off", n.Load())
	}
}

func TestAutoRecheckNotInEnforcedMode(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('f')), time.Now().UTC())
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		io.WriteString(w, `{}`)
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(time.Now().UTC())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, policy.Default(), true, clk, nil)
	select {
	case d := <-clk.waiting:
		t.Fatalf("enforced mode still scheduled a wait of %v", d)
	case <-time.After(50 * time.Millisecond):
	}
	if n.Load() != 0 {
		t.Fatalf("lookups = %d, want 0 in enforced mode", n.Load())
	}
}

func TestAutoRecheckStopsWithContext(t *testing.T) {
	home, led := testHome(t)
	saveApproved(t, led, npmRef("left-pad", "1.0.0", digest('1')), time.Now().UTC())
	started := make(chan struct{})
	release := make(chan struct{})
	var n atomic.Int32
	srv := osvServer(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(time.Now().UTC())
	ctx, cancel := context.WithCancel(context.Background())
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)
	clk.advance(clk.nextWait(t))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("lookup did not start")
	}
	cancel()
	select {
	case <-clk.waiting:
		t.Fatal("scheduled another wait after the server context ended")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
}

func TestAutoRecheckSendsOnlyNameAndVersion(t *testing.T) {
	home, led := testHome(t)
	ref := npmRef("left-pad", "1.3.0", digest('2'))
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
	oldURL := osvQueryURL
	osvQueryURL = srv.URL
	t.Cleanup(func() { osvQueryURL = oldURL })

	clk := newFakeClock(time.Now().UTC())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startBackgroundRecheck(ctx, home, policy.Default(), false, clk, nil)
	clk.advance(clk.nextWait(t))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("requests = %d, want 1", len(bodies))
	}
	var q map[string]any
	if err := json.Unmarshal(bodies[0], &q); err != nil {
		t.Fatal(err)
	}
	pkg, _ := q["package"].(map[string]any)
	if q["version"] != "1.3.0" || pkg["name"] != "left-pad" || pkg["ecosystem"] != "npm" {
		t.Fatalf("query = %s", bodies[0])
	}
	raw := string(bodies[0])
	for _, leak := range []string{ref.Digest, ref.Source, "sha256"} {
		if strings.Contains(raw, leak) {
			t.Errorf("request leaked %q: %s", leak, raw)
		}
	}
}

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiting chan time.Duration
	timers  []fakeTimer
}

type fakeTimer struct {
	at time.Time
	ch chan struct{}
}

func newFakeClock(now time.Time) *fakeClock {
	return &fakeClock{now: now, waiting: make(chan time.Duration, 8)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Wait(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	t := fakeTimer{at: c.now.Add(d), ch: make(chan struct{})}
	c.timers = append(c.timers, t)
	c.mu.Unlock()
	c.waiting <- d
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.ch:
		return nil
	}
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var keep []fakeTimer
	for _, t := range c.timers {
		if !t.at.After(c.now) {
			close(t.ch)
		} else {
			keep = append(keep, t)
		}
	}
	c.timers = keep
	c.mu.Unlock()
}

func (c *fakeClock) nextWait(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.waiting:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the scheduler")
		return 0
	}
}

func (c *fakeClock) waitLookups(t *testing.T, n *atomic.Int32, want int32) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if n.Load() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("lookups = %d, want at least %d", n.Load(), want)
}

func TestLastCompletePathIsInStateDir(t *testing.T) {
	home := t.TempDir()
	if filepath.Dir(lastCompletePath(home)) != home {
		t.Fatalf("state file %s is not in the state directory", lastCompletePath(home))
	}
}

func TestUntilDueIgnoresFutureTimes(t *testing.T) {
	h, now := t.TempDir(), time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	if err := saveLastComplete(h, now.Add(1000*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if d := untilDue(h, now); d != recheckSoon {
		t.Fatalf("waits %v", d)
	}
}
