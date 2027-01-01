// Command landwaiter inspects what AI agents download before they can use it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ca"
	"github.com/aryanbonigala/landwaiter/internal/enforce"
	"github.com/aryanbonigala/landwaiter/internal/gateway"
	"github.com/aryanbonigala/landwaiter/internal/hook"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/observe"
	"github.com/aryanbonigala/landwaiter/internal/policy"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"github.com/aryanbonigala/landwaiter/internal/registries"
	"github.com/aryanbonigala/landwaiter/internal/update"
)

var version = "dev"

const usage = `landwaiter inspects what AI agents download before they can use it.

Usage:
  landwaiter start | stop | status      control the local gateway
  landwaiter env [--powershell]         print shell settings that use the gateway
  landwaiter exec -- COMMAND...         run one command through the gateway
  landwaiter run [flags] -- COMMAND...  run an agent in enforced mode (Docker)
  landwaiter scan [--json|--sarif] FILE inspect a local archive or script offline
  landwaiter log [-n N]                 show recent decisions
  landwaiter report [--json|--sarif] DIGEST
  landwaiter observe DIGEST|FILE        run it in a throwaway container and report what it does
  landwaiter recheck [--json]           re-check given packages against OSV
  landwaiter approve DIGEST [REASON]    permit exactly these bytes
  landwaiter revoke DIGEST
  landwaiter init codex [--write]       set up OpenAI Codex
  landwaiter hook claude|codex          agent hook entry point
  landwaiter update                     install the newest release now
  landwaiter version

State and policy live in ~/.landwaiter (override with LANDWAITER_HOME).
`

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "landwaiter:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func home() (string, error) {
	if h := os.Getenv("LANDWAITER_HOME"); h != "" {
		return filepath.Abs(h)
	}
	u, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(u, ".landwaiter"), nil
}

func defaultAddr() string {
	if a := os.Getenv("LANDWAITER_ADDR"); a != "" {
		return a
	}
	return "127.0.0.1:" + enforce.Port
}

func run(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(usage)
		return 2, nil
	}
	h, err := home()
	if err != nil {
		return 1, err
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "serve":
		self, err := os.Executable() // before an update replaces it
		if err != nil {
			return 1, err
		}
		updated, err := serve(h, self, args)
		if updated && err == nil {
			err = again(self)
		}
		return 0, err
	case "update":
		return 0, updateCmd(h)
	case "start":
		return 0, ensure(h)
	case "stop":
		return 0, stop(h)
	case "status":
		return status(h, args)
	case "env":
		if err := private.MkdirAll(h); err == nil {
			learnRegistries(h, "", "")
		}
		show := exports
		if len(args) == 1 && args[0] == "--powershell" {
			show = powerShellExports
		} else if len(args) > 0 {
			return 2, errors.New("usage: landwaiter env [--powershell]")
		}
		s, err := show(h, "")
		fmt.Print(s)
		return 0, err
	case "exec":
		return execCmd(h, args)
	case "run":
		return runCmd(h, args)
	case "scan":
		return scan(args)
	case "log":
		return 0, showLog(h, args)
	case "report":
		return 0, report(h, args)
	case "observe":
		return observeCmd(h, args)
	case "recheck":
		return recheck(h, args)
	case "approve", "revoke":
		return 0, approve(h, cmd, args)
	case "init":
		return 0, initAgent(h, args)
	case "hook":
		return hookCmd(h, args)
	case "version", "--version":
		fmt.Println("landwaiter", currentVersion())
		return 0, nil
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0, nil
	}
	return 2, fmt.Errorf("unknown command %q; see landwaiter help", cmd)
}

func policyPath(h string) string { return filepath.Join(h, "policy.json") }

// serve runs the gateway. again is true if it ended for a new version to take over.
func serve(h, self string, args []string) (again bool, err error) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", defaultAddr(), "listen address")
	enforced := fs.Bool("enforced", false, "deny all egress that is not inspected or allowed by policy")
	fs.Parse(args)

	pol, err := policy.Load(policyPath(h))
	if err != nil {
		return false, err
	}
	led, err := ledger.Open(h)
	if err != nil {
		return false, err
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		return false, err
	}
	// After the port is taken, so that no other gateway is using the certificate.
	authority, err := ca.Repair(filepath.Join(h, "ca"))
	if err != nil {
		return false, err
	}
	if !*enforced {
		if err := os.WriteFile(filepath.Join(h, "gateway.pid"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			return false, err
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	lg := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	lg.Printf("gateway listening on %s (enforced=%v)", l.Addr(), *enforced)
	startBackgroundRecheck(ctx, h, pol, *enforced, wallClock{}, lg)
	g := gateway.New(authority, led, pol, *enforced, lg)
	idle := g.Idle
	if (pol.Observe || pol.ObserveInstalls) && !*enforced {
		o := newAutoObserver(h, led, lg)
		if pol.Observe {
			g.OnRefused = o.refused
		}
		if pol.ObserveInstalls {
			g.OnInstall = o.installs(ctx)
		}
		go func() {
			if err := observe.Prepare(ctx); err != nil {
				lg.Printf("observe: the sandbox is not ready: %v", err)
			}
		}()
		go o.loop(ctx)
		idle = func() time.Duration {
			if o.busy() {
				return 0
			}
			return g.Idle()
		}
		defer func() { // let a running container be removed
			cancel()
			select {
			case <-o.done:
			case <-time.After(15 * time.Second):
			}
		}()
	}
	var updated atomic.Bool
	if updatable(h, self) {
		startAutoUpdate(ctx, h, pol, *enforced, wallClock{}, lg, releaseInstaller(h, self, time.Duration(pol.UpdateAfterDays)*24*time.Hour), idle, func() {
			updated.Store(true)
			cancel()
		})
	}
	err = g.Serve(ctx, l)
	return updated.Load(), err
}

// healthy asks the gateway for its reserved page.
func healthy(addr string) bool {
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr}), DisableKeepAlives: true}}
	resp, err := c.Get("http://" + gateway.HealthHost + "/")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	return string(b) == "landwaiter ok\n"
}

func ensure(h string) error {
	addr := defaultAddr()
	if healthy(addr) {
		return nil
	}
	if err := private.MkdirAll(h); err != nil {
		return err
	}
	if _, err := policy.Load(policyPath(h)); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(h, "gateway.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	c := exec.Command(self, "serve", "--addr", addr)
	c.Dir, c.Stdout, c.Stderr = h, logf, logf
	c.Env = append(os.Environ(), "LANDWAITER_HOME="+h)
	detach(c)
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	for range 100 {
		if healthy(addr) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("gateway did not start on %s; see %s%s", addr, logf.Name(), update.Back(h, currentVersion(), self))
}

func stop(h string) error {
	if !healthy(defaultAddr()) {
		return errors.New("gateway is not running")
	}
	b, err := os.ReadFile(filepath.Join(h, "gateway.pid"))
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	return terminate(pid)
}

func status(h string, args []string) (int, error) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	quiet := fs.Bool("quiet", false, "only set the exit code")
	addr := fs.String("addr", defaultAddr(), "gateway address")
	fs.Parse(args)
	self, err := os.Executable()
	if err != nil {
		return 1, err
	}
	ok := healthy(*addr)
	if !*quiet {
		state := "not running"
		if ok {
			state = "running"
		}
		fmt.Printf("gateway  %s (%s)\nstate    %s\n", state, *addr, h)
		if _, err := policy.Load(policyPath(h)); err != nil {
			return 1, err
		}
		// A copy that is updated in another way can have a note from an earlier version.
		if note := update.Load(h).Note(); note != "" && updatable(h, self) {
			fmt.Println("update  ", note)
		}
	}
	if !ok {
		return 1, nil
	}
	return 0, nil
}

// proxyEnv is every setting that makes common tools use the gateway. Separate
// caches keep files fetched before landwaiter from being reused unseen.
func proxyEnv(proxy, caDir, cacheDir string) []string {
	bundle, own := caDir+"/ca-bundle.pem", caDir+"/ca.pem"
	return []string{
		"HTTPS_PROXY=" + proxy, "https_proxy=" + proxy, "HTTP_PROXY=" + proxy, "http_proxy=" + proxy,
		"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1",
		"YARN_HTTPS_PROXY=" + proxy, "YARN_HTTP_PROXY=" + proxy, "YARN_HTTPS_CA_FILE_PATH=" + bundle,
		"NODE_EXTRA_CA_CERTS=" + own,
		"SSL_CERT_FILE=" + bundle, "REQUESTS_CA_BUNDLE=" + bundle, "PIP_CERT=" + bundle, "CURL_CA_BUNDLE=" + bundle,
		"GIT_SSL_CAINFO=" + bundle, "CARGO_HTTP_CAINFO=" + bundle,
		"npm_config_cache=" + cacheDir + "/npm", "PIP_CACHE_DIR=" + cacheDir + "/pip", "UV_CACHE_DIR=" + cacheDir + "/uv",
	}
}

func localEnv(h, session string) ([]string, error) {
	if _, err := ca.Load(filepath.Join(h, "ca")); err != nil {
		return nil, err
	}
	if session != "" {
		session += ":x@" // git prompts if the password is missing
	}
	env := proxyEnv("http://"+session+defaultAddr(), filepath.Join(h, "ca"), filepath.Join(h, "cache"))
	env = append(env, gitSettings(os.Getenv("GIT_CONFIG_COUNT"), session != "", runtime.GOOS)...)
	if session != "" {
		// Without this git waits to be asked for the session, which never happens,
		// and its messages would reach every agent.
		env = append(env, "GIT_HTTP_PROXY_AUTHMETHOD=basic")
	}
	if pol, err := policy.Load(policyPath(h)); err == nil && pol.ObserveInstalls {
		env = append(env, patience()...)
	}
	if runtime.GOOS == "windows" {
		env = append(env, curlEnv(h)...)
	}
	return append(env, wgetEnv(h)...), nil
}

// patience makes package managers wait for the sandbox, which can take longer
// than they do by default. pip gives up after about 100 seconds.
func patience() []string {
	var env []string
	for _, kv := range []string{"PIP_TIMEOUT=300", "UV_HTTP_TIMEOUT=300", "npm_config_fetch_timeout=300000", "YARN_HTTP_TIMEOUT=300000", "POETRY_REQUESTS_TIMEOUT=300"} {
		if k, _, _ := strings.Cut(kv, "="); os.Getenv(k) == "" {
			env = append(env, kv)
		}
	}
	return env
}

// curlEnv does for the curl of Windows what wgetEnv does for wget: it ignores
// CURL_CA_BUNDLE, and refuses a certificate whose revocation it cannot look up, which
// that of the gateway does not offer. The gateway checks the servers itself.
func curlEnv(h string) []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	ours := filepath.Join(h, "ca", "curl")
	for _, dir := range []string{os.Getenv("CURL_HOME"), os.Getenv("XDG_CONFIG_HOME"), os.Getenv("HOME"), home, os.Getenv("APPDATA")} {
		for _, name := range []string{".curlrc", "_curlrc"} {
			if _, err := os.Stat(filepath.Join(dir, name)); dir != "" && dir != ours && err == nil {
				return nil
			}
		}
	}
	bundle := filepath.ToSlash(filepath.Join(h, "ca", "ca-bundle.pem")) // a backslash would start an escape
	if os.MkdirAll(ours, 0o700) != nil ||
		os.WriteFile(filepath.Join(ours, ".curlrc"), []byte("cacert = \""+bundle+"\"\nssl-revoke-best-effort\n"), 0o644) != nil {
		return nil // curl then refuses the gateway's certificate, which is safe
	}
	return []string{"CURL_HOME=" + ours}
}

// wgetEnv points wget at the certificates through a settings file, because the
// GnuTLS build that recent Debian and Ubuntu ship ignores SSL_CERT_FILE. The file
// replaces the user's own, so it is not used if there is one.
func wgetEnv(h string) []string {
	if os.Getenv("WGETRC") != "" {
		return nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		if _, err := os.Stat(filepath.Join(home, ".wgetrc")); err == nil {
			return nil
		}
	}
	rc := filepath.Join(h, "ca", "wgetrc")
	if err := os.WriteFile(rc, []byte("ca_certificate = "+filepath.Join(h, "ca", "ca-bundle.pem")+"\n"), 0o644); err != nil {
		return nil // wget then refuses the gateway's certificate, which is safe
	}
	return []string{"WGETRC=" + rc}
}

// gitSettings stops git from saving the session label in the proxy address as
// a login, which on macOS puts it in the user's keychain. On Windows git would
// only trust the certificates of the system. The settings are added to any that
// are already passed to git this way.
func gitSettings(count string, session bool, goos string) (env []string) {
	var set [][2]string
	if session {
		set = append(set, [2]string{"credential.http://" + defaultAddr() + ".helper", ""})
	}
	if goos == "windows" {
		set = append(set, [2]string{"http.sslBackend", "openssl"})
	}
	if set == nil {
		return nil
	}
	n, _ := strconv.Atoi(count)
	n = max(n, 0)
	for _, kv := range set {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", n, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", n, kv[1]))
		n++
	}
	return append(env, fmt.Sprintf("GIT_CONFIG_COUNT=%d", n))
}

func exports(h, session string) (string, error) {
	return settings(h, session, "export %s='%s'\n", strings.NewReplacer("'", `'\''`))
}

// powerShellExports is for: landwaiter env --powershell | Out-String | Invoke-Expression
func powerShellExports(h, session string) (string, error) {
	// To PowerShell a typographic quote is a quote as well.
	return settings(h, session, "$env:%s = '%s'\n", strings.NewReplacer("'", "''", "‘", "‘‘", "’", "’’", "‚", "‚‚", "‛", "‛‛"))
}

// settings writes each variable as line, with its value made safe by quotes.
func settings(h, session, line string, quotes *strings.Replacer) (string, error) {
	env, err := localEnv(h, session)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		fmt.Fprintf(&b, line, k, quotes.Replace(v))
	}
	return b.String(), nil
}

// routed reports whether a proxy setting leads to the gateway.
func routed(proxy string) bool {
	u, err := url.Parse(proxy)
	return err == nil && u.Host == defaultAddr()
}

func afterDashes(args []string) []string {
	if len(args) > 0 && args[0] == "--" {
		return args[1:]
	}
	return args
}

func execCmd(h string, args []string) (int, error) {
	args = afterDashes(args)
	if len(args) == 0 {
		return 2, errors.New("usage: landwaiter exec -- COMMAND")
	}
	if err := ensure(h); err != nil {
		return 1, err
	}
	learnRegistries(h, "", strings.Join(args, " "))
	id := fmt.Sprintf("exec-%d-%d", os.Getpid(), time.Now().UnixNano())
	env, err := localEnv(h, id)
	if err != nil {
		return 1, err
	}
	start := time.Now()
	c := exec.Command(args[0], args[1:]...)
	c.Env = append(os.Environ(), env...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = c.Run()
	if events, eerr := (&ledger.Ledger{Dir: h}).Events(start); eerr == nil {
		if s := hook.Summarize(ledger.ForSession(events, id)); s != "" {
			fmt.Fprintln(os.Stderr, "\n"+s)
		}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func runCmd(h string, args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	o := enforce.Options{Home: h}
	var env list
	fs.StringVar(&o.Image, "image", "node:24-bookworm", "container image that holds the agent")
	fs.StringVar(&o.Gateway, "gateway-image", "landwaiter-gateway", "gateway image, built as described in docs/enforced.md")
	fs.StringVar(&o.Workspace, "workspace", ".", "directory the agent may change")
	fs.StringVar(&o.Branch, "branch", "", "let the agent work in a clone, and bring its commits back as this new branch")
	fs.StringVar(&o.Runtime, "runtime", "", "OCI runtime, such as runsc for gVisor")
	fs.StringVar(&o.Memory, "memory", "4g", "memory limit")
	fs.IntVar(&o.Pids, "pids", 512, "process limit")
	fs.BoolVar(&o.TTY, "tty", isTerminal(os.Stdin), "allocate a terminal")
	fs.Var(&env, "env", "environment variable to give the agent (repeatable)")
	fs.Parse(args)
	o.Env, o.Command = env, fs.Args()
	empty := false // such as from a variable that is not set: the agent would get the repository itself
	fs.Visit(func(f *flag.Flag) { empty = empty || f.Name == "branch" && o.Branch == "" })
	if empty {
		return 2, errors.New("--branch needs a name")
	}
	if _, err := policy.Load(policyPath(h)); err != nil {
		return 1, err
	}
	if _, err := ledger.Open(h); err != nil {
		return 1, err
	}
	if _, err := ca.Load(filepath.Join(h, "ca")); err != nil {
		return 1, err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return enforce.Run(ctx, o, proxyEnv)
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull) // also a device, and standard input never has its name
	return err != nil || !os.SameFile(st, null)
}

// learnRegistries tells the gateway which registries are configured here. It
// must not get in the way: without it they are passed through and logged.
func learnRegistries(h, dir, command string) {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	if dir == "" {
		if dir, err = os.Getwd(); err != nil {
			return
		}
	}
	if err := registries.Add(h, registries.Find(home, dir, command)); err != nil {
		fmt.Fprintln(os.Stderr, "landwaiter: registries:", err)
	}
}

func hookCmd(h string, args []string) (int, error) {
	if len(args) != 1 || args[0] != "claude" && args[0] != "codex" {
		return 2, errors.New("usage: landwaiter hook claude|codex")
	}
	err := hook.Run(hook.Agent(args[0]), hook.Host{
		Home:    h,
		Exports: func(id string) (string, error) { return exports(h, id) },
		Ensure:  func() error { return ensure(h) },
		Routed:  func() bool { return routed(os.Getenv("HTTPS_PROXY")) },
		Learn:   func(dir, command string) { learnRegistries(h, dir, command) },
		Policy:  func() (policy.Policy, error) { return policy.Load(policyPath(h)) },
	}, os.Stdin, os.Stdout)
	if err != nil {
		// Exit 2 is the only status both agents treat as "do not proceed".
		return 2, err
	}
	return 0, nil
}

func approve(h, cmd string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: landwaiter %s DIGEST", cmd)
	}
	args[0] = ledger.Normalize(args[0])
	led, err := ledger.Open(h)
	if err != nil {
		return err
	}
	if cmd == "revoke" {
		ok, err := led.Revoke(args[0])
		if err == nil && !ok {
			err = errors.New("there was no approval for that digest")
		}
		return err
	}
	rec, err := led.Record(args[0])
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("no investigation is recorded for that digest")
	}
	if err != nil {
		return err
	}
	if rec.Evidence.Intel != nil && len(rec.Evidence.Intel.Malicious) > 0 {
		return errors.New("this is a known malicious package and cannot be approved")
	}
	if err := led.Approve(args[0], strings.Join(args[1:], " ")); err != nil {
		return err
	}
	fmt.Printf("Approved %s for exactly these bytes: %s\n", rec.Evidence.Ref.Label(), args[0])
	return nil
}

func scan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the full record as JSON")
	sarif := fs.Bool("sarif", false, "print findings as SARIF 2.1.0")
	kind := fs.String("kind", "", "npm, pypi, crates.io, git or file (guessed from the name)")
	arg, ok := parseOne(fs, args)
	if !ok {
		return 2, errors.New("usage: landwaiter scan FILE")
	}
	switch artifact.Kind(*kind) {
	case "", artifact.NPM, artifact.PyPI, artifact.Crate, artifact.Git, artifact.File:
	default: // it would be inspected without the rules for its kind
		return 2, fmt.Errorf("unknown kind %q; use npm, pypi, crates.io, git or file", *kind)
	}
	h, err := home()
	if err != nil {
		return 1, err
	}
	pol, err := policy.Load(policyPath(h)) // the hosts that the user trusts are in it
	if err != nil {
		return 1, err
	}
	rec, err := scanFile(arg, artifact.Kind(*kind), pol.InspectHosts...)
	if err != nil {
		return 1, err
	}
	if err := printRecord(os.Stdout, rec, *asJSON, *sarif); err != nil {
		return 1, err
	}
	if rec.Decision.Verdict != policy.Approved {
		return 3, nil
	}
	return 0, nil
}

func showLog(h string, args []string) error {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	n := fs.Int("n", 20, "number of events")
	fs.Parse(args)
	events, err := (&ledger.Ledger{Dir: h}).Events(time.Time{})
	if err != nil {
		return err
	}
	for _, e := range events[max(0, len(events)-*n):] {
		v := string(e.Verdict)
		if v == "" {
			v = strings.ToUpper(e.Type)
		}
		fmt.Printf("%s  %-15s  %s\n", e.Time.Local().Format("2006-01-02 15:04:05"), v, clean(e.Label))
		if e.Verdict != policy.Approved && e.Type != "tunnel" {
			for _, r := range e.Reasons {
				fmt.Printf("%23s- %s\n", "", r)
			}
			if e.Digest != "" {
				fmt.Printf("%23s  %s\n", "", e.Digest)
			}
		}
	}
	return nil
}

func report(h string, args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the full record as JSON")
	sarif := fs.Bool("sarif", false, "print findings as SARIF 2.1.0")
	arg, ok := parseOne(fs, args)
	if !ok {
		return errors.New("usage: landwaiter report DIGEST")
	}
	rec, err := (&ledger.Ledger{Dir: h}).Record(ledger.Normalize(arg))
	if err != nil {
		return err
	}
	seen, err := readObservation(h, rec.Evidence.Ref.Digest)
	if err != nil || *asJSON || *sarif {
		return printRecord(os.Stdout, rec, *asJSON, *sarif)
	}
	rec.Evidence.Skipped = slices.DeleteFunc(rec.Evidence.Skipped, func(s string) bool { return s == "behavioural sandbox execution" })
	if err := printRecord(os.Stdout, rec, false, false); err != nil {
		return err
	}
	fmt.Print("\nSandbox run\n\n")
	printObservation(os.Stdout, seen.Report)
	return nil
}

func jsonOut(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

// parseOne parses flags on either side of exactly one argument. The flag
// package alone stops at the first argument.
func parseOne(fs *flag.FlagSet, args []string) (string, bool) {
	fs.Parse(args)
	if fs.NArg() == 0 {
		return "", false
	}
	arg := fs.Arg(0)
	fs.Parse(fs.Args()[1:])
	return arg, fs.NArg() == 0
}
