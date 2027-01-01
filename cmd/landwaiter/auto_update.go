package main

import (
	"context"
	"fmt"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/policy"
	"github.com/aryanbonigala/landwaiter/internal/update"
)

const (
	updateSoon  = time.Minute
	updateEvery = 24 * time.Hour
	updateRetry = 4 * time.Hour
	// A restart waits until nothing has been downloaded for a while. A connection
	// that never ends must not postpone it forever.
	quiet     = 30 * time.Second
	quietStep = 5 * time.Second
	quietMax  = 12 * time.Hour
)

func currentVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return version
}

// released returns the version of a release, or none for a copy built from source. Go
// gives that the version too, if the source is just at a release, but also where it
// comes from. It does not for go install with a version.
func released() string {
	if bi, ok := debug.ReadBuildInfo(); ok && version == "dev" {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				return ""
			}
		}
	}
	return currentVersion()
}

// updatable reports whether this copy looks after itself: neither a package manager
// nor somebody who builds it from source does.
func updatable(h, self string) bool {
	_, err := update.New(self, h, nil)
	return err == nil && update.Newer(released(), "v0.0.0")
}

// installer finds and installs a release that is old enough. It returns its version,
// or none if there is nothing to do. With an error, the version is the one that
// could not be installed.
type installer func(ctx context.Context) (string, error)

func releaseInstaller(h, self string, age time.Duration) installer {
	return func(ctx context.Context) (string, error) {
		u, err := update.New(self, h, &http.Transport{Proxy: nil, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: time.Minute}) // the proxy could be this gateway
		if err != nil {
			return "", err
		}
		// Somebody may have replaced the program already. Then only the restart is left.
		if there, err := update.Version(ctx, u.Path); err == nil && update.Newer(there, currentVersion()) {
			return there, nil
		}
		rel, err := u.Find(ctx, released(), age)
		if err != nil || rel == nil {
			return "", err
		}
		return rel.Version, u.Install(ctx, rel, filepath.Join(h, update.PreviousFile))
	}
}

// startAutoUpdate looks for a new release every day in managed mode. After it has
// installed one, it calls restart as soon as the gateway is idle.
func startAutoUpdate(ctx context.Context, h string, pol policy.Policy, enforced bool, clk clock, lg *log.Logger, install installer, idle func() time.Duration, restart func()) {
	if enforced || pol.UpdateAfterDays == 0 {
		return
	}
	go func() {
		defer func() {
			if recover() != nil {
				lg.Printf("update: stopped after a panic")
			}
		}()
		for wait := updateSoon; clk.Wait(ctx, wait) == nil; {
			v, err := install(ctx)
			if ctx.Err() != nil {
				return
			}
			wait = updateEvery
			if err != nil {
				update.Save(h, update.State{When: clk.Now(), Version: v, Problem: err.Error()})
				lg.Printf("update: %v", err)
				wait = updateRetry
				continue
			}
			update.Save(h, update.State{When: clk.Now(), Version: v})
			if v == "" {
				continue
			}
			lg.Printf("update: %s is installed, the gateway restarts when it is idle", v)
			for end := clk.Now().Add(quietMax); idle() < quiet && clk.Now().Before(end); {
				if clk.Wait(ctx, quietStep) != nil {
					return
				}
			}
			restart()
			return
		}
	}()
}

// updateCmd installs the newest release at once, because a person asked for it.
func updateCmd(h string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !update.Newer(released(), "v0.0.0") {
		return fmt.Errorf("this copy was built from source (%s), so update it the same way", currentVersion())
	}
	if err := private.MkdirAll(h); err != nil {
		return err
	}
	v, err := releaseInstaller(h, self, 0)(context.Background())
	if err != nil {
		return err
	}
	if v == "" {
		fmt.Println("landwaiter", currentVersion(), "is the newest release")
		return nil
	}
	update.Save(h, update.State{When: time.Now(), Version: v})
	fmt.Printf("landwaiter %s is installed. A gateway that is running uses it after: landwaiter stop\n", v)
	return nil
}
