// Package update replaces landwaiter with a newer release.
//
// It trusts the releases that GitHub shows for this project. An attacker who can
// publish there can change the digests as well, so the defence is time: only what
// has been public and unchanged for some days is installed.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
)

// Where releases come from is part of the program and cannot be configured, so
// that nothing that runs as the user can name another place.
const (
	releasesURL = "https://api.github.com/repos/aryanbonigala/landwaiter/releases?per_page=100"
	maxProgram  = 200 << 20
)

// Updater installs releases over the program at Path.
type Updater struct {
	Path   string // the program, without links
	home   string // of landwaiter, for the settings
	url    string
	client *http.Client
	tryRun func(ctx context.Context, path, version, home string) error
}

// New returns an updater for the program at path, which has its settings in home.
func New(path, home string, transport http.RoundTripper) (*Updater, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	for _, dir := range []string{"/Cellar/", "/nix/store/", "/snap/"} {
		if strings.Contains(real, dir) {
			return nil, errors.New("a package manager looks after this copy, so update it there")
		}
	}
	return &Updater{Path: real, home: home, url: releasesURL, tryRun: tryRun, client: &http.Client{Transport: transport, Timeout: 10 * time.Minute, CheckRedirect: onlyGitHub}}, nil
}

func onlyGitHub(r *http.Request, via []*http.Request) error {
	host := r.URL.Hostname()
	if len(via) > 5 || r.URL.Scheme != "https" || host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return fmt.Errorf("the download leads to %s", foreign(r.URL.Host))
	}
	return nil
}

// Release is one that can be installed on this computer.
type Release struct {
	Version string
	url     string
	digest  string
}

type release struct {
	Tag        string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Published  time.Time `json:"published_at"`
	Assets     []struct {
		Name    string    `json:"name"`
		Updated time.Time `json:"updated_at"`
		Digest  string    `json:"digest"`
		URL     string    `json:"browser_download_url"`
	} `json:"assets"`
}

// Find returns the newest release above current that has been public, with the same
// file, for at least age. It returns nil if there is none.
func (u *Updater) Find(ctx context.Context, current string, age time.Duration) (*Release, error) {
	now, ok := parse(current)
	if !ok {
		return nil, nil // built from source
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.url, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "application/vnd.github+json")
	r.Header.Set("User-Agent", "landwaiter")
	resp, err := u.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", foreign(resp.Status))
	}
	// The clock of GitHub counts, because the one of this computer can be wrong.
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return nil, errors.New("GitHub sent no date")
	}
	var list []release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&list); err != nil {
		return nil, err
	}
	var best *Release
	name := "landwaiter-" + runtime.GOOS + "-" + runtime.GOARCH
	for _, rel := range list {
		v, ok := parse(rel.Tag)
		if !ok || !newer(v, now) || rel.Draft || rel.Prerelease || rel.Published.IsZero() || date.Sub(rel.Published) < age {
			continue
		}
		for _, a := range rel.Assets {
			digest, ok := strings.CutPrefix(a.Digest, "sha256:")
			if a.Name != name || !ok || len(digest) != 64 || a.Updated.IsZero() || date.Sub(a.Updated) < age {
				continue // a file that was exchanged has to wait again
			}
			best, now = &Release{rel.Tag, a.URL, digest}, v
		}
	}
	return best, nil
}

// Install puts a release in the place of the program. The old one stays unless the
// new one is complete, has the right digest and starts. It is kept at previous.
func (u *Updater) Install(ctx context.Context, rel *Release, previous string) error {
	info, err := os.Stat(u.Path)
	if err != nil {
		return err
	}
	// In the same folder, because only then the exchange is a single step.
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(u.Path), ".landwaiter-update-*"))
	for _, f := range left { // of an attempt that was interrupted
		if i, err := os.Lstat(f); err == nil && time.Since(i.ModTime()) > 24*time.Hour {
			os.Remove(f)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(u.Path), ".landwaiter-update-*")
	if err != nil {
		return fmt.Errorf("cannot write next to %s: %w", u.Path, err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := u.download(ctx, rel, tmp); err != nil {
		return err
	}
	if err := errors.Join(sameOwner(tmp, info), tmp.Chmod(info.Mode().Perm()|0o500), tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := u.tryRun(ctx, tmp.Name(), rel.Version, u.home); err != nil {
		return fmt.Errorf("%s does not start here: %w", rel.Version, err)
	}
	if err := copyFile(u.Path, previous); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), u.Path)
}

func (u *Updater) download(ctx context.Context, rel *Release, to io.Writer) error {
	at, err := url.Parse(rel.url)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.url, nil)
	if err != nil {
		return err
	}
	if u.url == releasesURL { // not in tests
		if err := onlyGitHub(&http.Request{URL: at}, nil); err != nil {
			return err
		}
	}
	r.Header.Set("User-Agent", "landwaiter")
	resp, err := u.client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the download answered %s", foreign(resp.Status))
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(to, h), io.LimitReader(resp.Body, maxProgram)); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != rel.digest {
		return fmt.Errorf("the download has the digest %s instead of %s", got, rel.digest)
	}
	return nil
}

// tryRun decides whether a release is ever installed by the copies that people have
// already, so what it expects may not change: see TestOldCopiesAcceptThisVersion.
//
// It starts the new version once as a gateway of its own, with a copy of the
// settings, because one that does not start would leave the computer without any.
func tryRun(ctx context.Context, path, version, home string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if v, err := Version(ctx, path); err != nil || v != version {
		return fmt.Errorf("it says it is %q: %v", foreign(v), err)
	}
	dir, err := os.MkdirTemp("", "landwaiter-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := copyFile(filepath.Join(home, "policy.json"), filepath.Join(dir, "policy.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Enforced, so that it does nothing by itself.
	c := exec.CommandContext(ctx, path, "serve", "--enforced", "--addr", "127.0.0.1:0")
	c.Dir, c.Env = dir, append(os.Environ(), "LANDWAITER_HOME="+dir)
	out, err := c.StderrPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	defer c.Wait()
	defer c.Process.Kill()
	last := "it ended without a message"
	for s := bufio.NewScanner(out); s.Scan(); {
		if last = s.Text(); strings.Contains(last, "gateway listening on ") {
			return nil
		}
	}
	return errors.New(foreign(last))
}

// sameOwner gives a new file to the owner of the old one, because with sudo it would
// belong to root.
func sameOwner(f *os.File, old os.FileInfo) error {
	if st, ok := old.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		return f.Chown(int(st.Uid), int(st.Gid))
	}
	return nil
}

// foreign makes text from elsewhere safe to show in a terminal.
func foreign(s string) string { return analyze.Clean(s, 200) }

// Version asks a program which version it is.
func Version(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, path, "version").Output()
	return strings.TrimSpace(strings.TrimPrefix(string(b), "landwaiter ")), err
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(to), ".copy-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	_, err = io.Copy(out, in)
	if info, e := in.Stat(); e == nil {
		err = errors.Join(err, sameOwner(out, info), out.Chmod(info.Mode().Perm()), out.Sync())
	}
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return os.Rename(out.Name(), to)
}

var reVersion = regexp.MustCompile(`^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})$`)

// parse accepts only the versions of releases, not those of a build from source.
func parse(s string) (v [3]int, ok bool) {
	m := reVersion.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, true
}

func newer(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// Newer reports whether version a is a release above version b.
func Newer(a, b string) bool {
	x, ok := parse(a)
	y, ok2 := parse(b)
	return ok && ok2 && newer(x, y)
}
