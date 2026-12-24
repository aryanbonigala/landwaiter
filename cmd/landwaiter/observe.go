package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ca"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/observe"
)

// observeCmd exits with 0 if it ran to its end and nothing suspicious was seen,
// 3 if something was, and 1 if that could not be found out.
func observeCmd(h string, args []string) (int, error) {
	fs := flag.NewFlagSet("observe", flag.ExitOnError)
	o := observe.Options{Home: h, Log: os.Stderr, EnvFor: proxyEnv}
	asJSON := fs.Bool("json", false, "print the result as JSON")
	kind := fs.String("kind", "", "npm, wheel, sdist or script (guessed from the name)")
	fs.StringVar(&o.Gateway, "gateway-image", "landwaiter-gateway", "gateway image, built as described in docs/enforced.md")
	fs.StringVar(&o.Runtime, "runtime", "", "OCI runtime, such as runsc for gVisor")
	fs.DurationVar(&o.Step, "limit", 45*time.Second, "time limit for each step")
	arg, ok := parseOne(fs, args)
	if !ok {
		return 2, errors.New("usage: landwaiter observe DIGEST|FILE")
	}
	led, err := ledger.Open(h)
	if err != nil {
		return 1, err
	}
	if _, err := ca.Load(filepath.Join(h, "ca")); err != nil {
		return 1, err
	}
	o.File, o.Name = arg, filepath.Base(arg)
	label := o.Name
	if d := ledger.Normalize(arg); ledger.ValidDigest(d) {
		if strings.HasPrefix(d, "git:") {
			return 1, errors.New("git repositories cannot be observed yet")
		}
		rec, err := led.Record(d)
		if err != nil {
			return 1, fmt.Errorf("no investigation is recorded for that digest: %w", err)
		}
		ref := rec.Evidence.Ref
		o.Digest, label = d, ref.Label()
		o.File = filepath.Join(h, "quarantine", strings.TrimPrefix(d, "sha256:"))
		src, _, _ := strings.Cut(ref.Source, "?")
		o.Name = src[strings.LastIndex(src, "/")+1:]
		if ref.Kind == artifact.NPM {
			o.Kind = observe.NPM
		}
		if _, err := os.Stat(o.File); err != nil {
			return 1, errors.New("only refused files are kept; download this one yourself and pass the file")
		}
	}
	if *kind != "" {
		o.Kind = observe.Kind(*kind)
	} else if o.Kind == "" {
		o.Kind = observe.GuessKind(o.Name)
	}
	if o.Kind == "" {
		return 2, errors.New("cannot tell what this is; use --kind npm, wheel, sdist or script")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	r, err := observe.Run(ctx, o)
	if err != nil {
		return 1, err
	}
	ev := ledger.Event{Type: "observe", Label: label, Digest: r.Digest}
	for _, f := range r.Findings {
		ev.Reasons = append(ev.Reasons, f.Title)
	}
	if err := led.Log(ev); err != nil {
		return 1, err
	}
	if *asJSON {
		err = jsonOut(os.Stdout, r)
	} else {
		printObservation(os.Stdout, r)
	}
	if err == nil && r.Suspicious() {
		return 3, nil
	}
	if err == nil && !r.Conclusive() {
		return 1, nil
	}
	return 0, err
}

func printObservation(w io.Writer, r *observe.Report) {
	word := "NOTHING SUSPICIOUS SEEN"
	if r.Suspicious() {
		word = "SUSPICIOUS"
	} else if !r.Conclusive() {
		word = "INCONCLUSIVE"
	}
	fmt.Fprintf(w, "%s  %s\n%s\n", word, clean(r.Subject), r.Digest)
	for _, s := range r.Steps {
		fmt.Fprintf(w, "  %-8s exit %d\n", s.Name, s.Exit)
	}
	for _, f := range r.Findings {
		step := ""
		if f.Path != "" {
			step = " during " + f.Path
		}
		fmt.Fprintf(w, "\n  %-8s %s%s\n           > %s\n", strings.ToUpper(f.Severity.String()), f.Title, step, clean(f.Excerpt))
	}
	fmt.Fprintln(w)
	for _, c := range r.Caveats {
		fmt.Fprintf(w, "Note: %s.\n", c)
	}
	fmt.Fprintln(w, "It ran once, without network, in a container. Software can detect that and behave. This does not approve anything.")
}
