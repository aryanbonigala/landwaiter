package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/intel"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

const (
	recheckEvery = 24 * time.Hour
	recheckRetry = time.Hour
	recheckSoon  = 2 * time.Second
)

var errRecheckIncomplete = errors.New("some lookups failed")

type clock interface {
	Now() time.Time
	Wait(ctx context.Context, d time.Duration) error
}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// Wait follows the wall clock in short steps, because a single timer stops
// while a laptop sleeps.
func (wallClock) Wait(ctx context.Context, d time.Duration) error {
	end := time.Now().Round(0).Add(d)
	for {
		left := time.Until(end)
		if left <= 0 {
			return ctx.Err()
		}
		t := time.NewTimer(min(left, 5*time.Minute))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

type lastCompleteFile struct {
	LastComplete time.Time `json:"last_complete"`
}

func lastCompletePath(h string) string { return filepath.Join(h, "recheck.json") }

func loadLastComplete(h string) (time.Time, bool) {
	b, err := os.ReadFile(lastCompletePath(h))
	if err != nil {
		return time.Time{}, false
	}
	var s lastCompleteFile
	if json.Unmarshal(b, &s) != nil || s.LastComplete.IsZero() {
		return time.Time{}, false
	}
	return s.LastComplete, true
}

func saveLastComplete(h string, t time.Time) error {
	if err := private.MkdirAll(h); err != nil {
		return err
	}
	b, err := json.Marshal(lastCompleteFile{LastComplete: t.UTC()})
	if err != nil {
		return err
	}
	return os.WriteFile(lastCompletePath(h), append(b, '\n'), 0o600)
}

func untilDue(h string, now time.Time) time.Duration {
	last, ok := loadLastComplete(h)
	// A time in the future is wrong and must not postpone the check.
	if !ok || last.After(now) || !now.Before(last.Add(recheckEvery)) {
		return recheckSoon
	}
	return last.Add(recheckEvery).Sub(now)
}

// startBackgroundRecheck runs past-download lookups in managed mode. It never
// blocks the caller. The goroutine stops when ctx ends.
func startBackgroundRecheck(ctx context.Context, h string, pol policy.Policy, enforced bool, clk clock, lg *log.Logger) {
	if enforced || !pol.Recheck {
		return
	}
	go func() {
		defer func() {
			if recover() != nil && lg != nil {
				lg.Printf("recheck: stopped after a panic")
			}
		}()
		loopAutoRecheck(ctx, h, clk, lg)
	}()
}

func loopAutoRecheck(ctx context.Context, h string, clk clock, lg *log.Logger) {
	retry := false
	for {
		wait := untilDue(h, clk.Now())
		if retry {
			wait = recheckRetry
		}
		if err := clk.Wait(ctx, wait); err != nil {
			return
		}
		if err := runBackgroundRecheck(ctx, h, clk, lg); err != nil {
			if ctx.Err() != nil {
				return
			}
			if lg != nil {
				lg.Printf("recheck: %v", err)
			}
			retry = true
			continue
		}
		retry = false
	}
}

func runBackgroundRecheck(ctx context.Context, h string, clk clock, lg *log.Logger) error {
	osv := &intel.OSV{URL: osvQueryURL, Client: &http.Client{Timeout: 15 * time.Second}, TTL: 0}
	rep, err := doRecheck(ctx, h, osv)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if len(rep.NotChecked) > 0 {
		return errRecheckIncomplete
	}
	if err := saveLastComplete(h, clk.Now()); err != nil {
		return err
	}
	if lg != nil {
		lg.Printf("recheck: checked %d, now known malware %d", rep.Checked, len(rep.Malicious))
	}
	return nil
}
