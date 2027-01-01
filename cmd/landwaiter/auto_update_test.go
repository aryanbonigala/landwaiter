package main

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/policy"
	"github.com/aryanbonigala/landwaiter/internal/update"
)

func TestAutoUpdate(t *testing.T) {
	h := t.TempDir()
	clk := newFakeClock(time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type answer struct {
		v   string
		err error
	}
	answers, restarted := make(chan answer, 4), make(chan bool, 1)
	idle := make(chan time.Duration, 4)
	startAutoUpdate(ctx, h, policy.Default(), false, clk, log.New(io.Discard, "", 0),
		func(context.Context) (string, error) { a := <-answers; return a.v, a.err },
		func() time.Duration { return <-idle }, func() { restarted <- true })
	step := func(want time.Duration) {
		t.Helper()
		if d := clk.nextWait(t); d != want {
			t.Fatalf("waits %v, want %v", d, want)
		}
		clk.advance(want)
	}
	answers <- answer{"v9.9.9", errors.New("disk full")}
	step(updateSoon)
	answers <- answer{}
	step(updateRetry) // the failure has been saved
	if s := update.Load(h); s.Version != "v9.9.9" || s.Problem != "disk full" {
		t.Errorf("%+v", s)
	}
	answers <- answer{"v9.9.9", nil}
	step(updateEvery)
	idle <- 0 // a download is running
	step(quietStep)
	select {
	case <-restarted:
		t.Fatal("restarted during a download")
	default:
	}
	idle <- quiet
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("no restart")
	}
	if s := update.Load(h); s.Version != "v9.9.9" || s.Problem != "" {
		t.Errorf("%+v", s)
	}
}

func TestAutoUpdateIsOff(t *testing.T) {
	off := policy.Default()
	off.UpdateAfterDays = 0
	for _, c := range []struct {
		pol      policy.Policy
		enforced bool
	}{{off, false}, {policy.Default(), true}} {
		clk := newFakeClock(time.Now())
		ctx, cancel := context.WithCancel(context.Background())
		startAutoUpdate(ctx, t.TempDir(), c.pol, c.enforced, clk, log.New(io.Discard, "", 0), nil, nil, nil)
		select {
		case <-clk.waiting:
			t.Errorf("runs with %d days, enforced %v", c.pol.UpdateAfterDays, c.enforced)
		case <-time.After(50 * time.Millisecond):
		}
		cancel()
	}
}

// Somebody can replace the program while the gateway runs. Then it only has to restart.
func TestFindsAReplacedProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	was := version
	version = "v0.0.1"
	defer func() { version = was }()
	bin := filepath.Join(t.TempDir(), "landwaiter")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.version=v0.0.2", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	before, _ := os.Stat(bin)
	v, err := releaseInstaller(t.TempDir(), bin, week)(context.Background())
	after, _ := os.Stat(bin)
	if v != "v0.0.2" || err != nil || !os.SameFile(before, after) {
		t.Error(v, err)
	}
}

const week = 7 * 24 * time.Hour
