package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const week = 7 * 24 * time.Hour

var today = time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)

func sum(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }

type file struct {
	Name    string    `json:"name"`
	Updated time.Time `json:"updated_at"`
	Digest  string    `json:"digest"`
	URL     string    `json:"browser_download_url"`
}

type entry struct {
	Tag        string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Published  time.Time `json:"published_at"`
	Assets     []file    `json:"assets"`
}

const program = "the new program"

// old is a release that is days old, with the right file for this computer.
func old(tag string, days int) entry {
	at := today.AddDate(0, 0, -days)
	return entry{Tag: tag, Published: at, Assets: []file{{"checksums.txt", at, "sha256:" + sum("x"), ""},
		{"landwaiter-" + runtime.GOOS + "-" + runtime.GOARCH + exe, at, "sha256:" + sum(program), ""}}}
}

func with(e entry, change func(*entry)) entry { change(&e); return e }

// site is GitHub with these releases, and an updater for a program in a folder of its own.
func site(t *testing.T, body string, list ...entry) *Updater {
	t.Helper()
	dir := t.TempDir()
	u := &Updater{Path: filepath.Join(dir, "landwaiter"), home: dir, tryRun: func(context.Context, string, string, string) error { return nil }}
	if err := os.WriteFile(u.Path, []byte("the old program"), 0o755); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", today.Format(http.TimeFormat))
		for _, e := range list {
			for i := range e.Assets {
				e.Assets[i].URL = s.URL + "/file"
			}
		}
		json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) })
	u.url, u.client = s.URL+"/list", s.Client()
	return u
}

func TestFind(t *testing.T) {
	for name, c := range map[string]struct {
		current string
		list    []entry
		want    string
	}{
		"old enough":                    {"v0.1.11", []entry{old("v0.1.12", 7)}, "v0.1.12"},
		"too new":                       {"v0.1.11", []entry{old("v0.1.12", 6)}, ""},
		"newest that is old":            {"v0.1.11", []entry{old("v0.1.14", 1), old("v0.1.12", 30), old("v0.1.13", 8)}, "v0.1.13"},
		"numbers, not text":             {"v0.1.9", []entry{old("v0.1.10", 9)}, "v0.1.10"},
		"never back":                    {"v0.1.12", []entry{old("v0.1.11", 90), old("v0.1.12", 60)}, ""},
		"draft":                         {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Draft = true })}, ""},
		"prerelease":                    {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Prerelease = true })}, ""},
		"odd version":                   {"v0.1.11", []entry{old("v0.1.12-rc1", 9), old("0.1.12", 9), old("v0.1.12\nx", 9)}, ""},
		"never published":               {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Published = time.Time{} })}, ""},
		"file exchanged later":          {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Assets[1].Updated = today.AddDate(0, 0, -1) })}, ""},
		"file without a digest":         {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Assets[1].Digest = "" })}, ""},
		"other digest":                  {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Assets[1].Digest = "md5:" + sum("x") })}, ""},
		"not for this computer":         {"v0.1.11", []entry{with(old("v0.1.12", 9), func(e *entry) { e.Assets = e.Assets[:1] })}, ""},
		"falls back to one with a file": {"v0.1.11", []entry{old("v0.1.12", 20), with(old("v0.1.13", 9), func(e *entry) { e.Assets = nil })}, "v0.1.12"},
		"built from source":             {"(devel)", []entry{old("v0.1.12", 9)}, ""},
		"built from a commit":           {"v0.1.12-0.20261228030123-4f4c9590aaaa", []entry{old("v0.1.12", 9)}, ""},
	} {
		rel, err := site(t, program, c.list...).Find(context.Background(), c.current, week)
		got := ""
		if rel != nil {
			got = rel.Version
		}
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", name, got, err, c.want)
		}
	}
}

func TestInstall(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		body string
		run  error
		ok   bool
	}{
		"good":           {program, nil, true},
		"another file":   {"something else", nil, false},
		"cut off":        {program[:5], nil, false},
		"does not start": {program, errors.New("no"), false},
	} {
		u := site(t, c.body, old("v0.1.12", 9))
		var tried string
		u.tryRun = func(_ context.Context, path, version, _ string) error {
			b, _ := os.ReadFile(path)
			tried = string(b) + " " + version
			return c.run
		}
		rel, err := u.Find(ctx, "v0.1.11", week)
		if err != nil || rel == nil {
			t.Fatal(rel, err)
		}
		previous := filepath.Join(t.TempDir(), "previous")
		err = u.Install(ctx, rel, previous)
		now, _ := os.ReadFile(u.Path)
		before, _ := os.ReadFile(previous)
		want, wantBefore := "the old program", ""
		if c.ok {
			want, wantBefore = program, "the old program"
		}
		if (err == nil) != c.ok || string(now) != want || string(before) != wantBefore {
			t.Errorf("%s: %v, program %q, previous %q", name, err, now, before)
		}
		if info, err := os.Stat(u.Path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %v %v", name, info.Mode(), err)
		}
		if c.ok && tried != program+" v0.1.12" {
			t.Errorf("%s: tried %q", name, tried)
		}
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(u.Path), ".*")); len(left) != 0 {
			t.Errorf("%s: left behind %v", name, left)
		}
	}
}

func TestInstallWhereItMayNotWrite(t *testing.T) {
	if os.Getuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("root may write anywhere, and Windows has no such mode")
	}
	u := site(t, program, old("v0.1.12", 9))
	os.Chmod(filepath.Dir(u.Path), 0o555)
	defer os.Chmod(filepath.Dir(u.Path), 0o755)
	rel, _ := u.Find(context.Background(), "v0.1.11", week)
	if err := u.Install(context.Background(), rel, filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "cannot write next to") {
		t.Error(err)
	}
}

func TestOnlyGitHub(t *testing.T) {
	for at, want := range map[string]bool{
		"https://github.com/a": true, "https://release-assets.githubusercontent.com/x": true,
		"http://github.com/a": false, "https://github.com.example.net/a": false, "https://evilgithubusercontent.com/a": false,
		"https://example.net/github.com": false, "https://github.com@example.net/": false,
	} {
		r, err := http.NewRequest(http.MethodGet, at, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := onlyGitHub(r, nil) == nil; got != want {
			t.Errorf("%s: %v", at, got)
		}
	}
	// A real updater refuses such an address before it sends anything.
	path, _ := os.Executable()
	u, err := New(path, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.download(context.Background(), &Release{url: "http://127.0.0.1:1/x"}, nil); err == nil || !strings.Contains(err.Error(), "leads to") {
		t.Error(err)
	}
}

func TestPackageManagersKeepTheirCopy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Cellar", "landwaiter")
	os.MkdirAll(dir, 0o755)
	real, link := filepath.Join(dir, "landwaiter"), filepath.Join(t.TempDir(), "landwaiter")
	os.WriteFile(real, nil, 0o755)
	if err := os.Symlink(real, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip(err) // needs a right that few accounts have
		}
		t.Fatal(err)
	}
	if _, err := New(link, "", nil); err == nil {
		t.Error("a copy of Homebrew would be replaced")
	}
}

func TestFindFails(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"error":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"no list": func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) },
		"no date": func(w http.ResponseWriter, _ *http.Request) { w.Header()["Date"] = nil; w.Write([]byte("[]")) },
	} {
		s := httptest.NewServer(h)
		u := &Updater{url: s.URL, client: s.Client()}
		if _, err := u.Find(context.Background(), "v0.1.11", week); err == nil {
			t.Errorf("%s: no error", name)
		}
		s.Close()
	}
}

func TestState(t *testing.T) {
	h := t.TempDir()
	if n := Load(h).Note(); n != "" {
		t.Error(n)
	}
	mode := os.FileMode(0o400)
	if runtime.GOOS == "windows" {
		mode = 0o600 // a file that may not be written cannot be replaced there
	}
	os.WriteFile(filepath.Join(h, stateFile), nil, mode) // as if somebody else had written it
	Save(h, State{When: today, Version: "v0.1.12", Problem: "disk full"})
	if n := Load(h).Note(); !strings.Contains(n, "v0.1.12") || !strings.Contains(n, "disk full") {
		t.Error(n)
	}
	Save(h, State{When: today, Version: "v0.1.12"})
	if n := Load(h).Note(); n != "" {
		t.Error(n)
	}
	Save(filepath.Join(h, "missing"), State{}) // must not panic
}

// A copy that is installed somewhere only takes a new version that does what is written
// here, and it cannot be corrected from afar. So the texts are repeated and not shared:
// if this test fails, change the program back, not the test.
func TestOldCopiesAcceptThisVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a program")
	}
	bin := filepath.Join(t.TempDir(), "landwaiter"+exe)
	if out, err := exec.Command("go", "build", "-ldflags", "-X main.version=v0.1.99", "-o", bin, "../../cmd/landwaiter").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := exec.Command(bin, "version").Output(); err != nil || string(out) != "landwaiter v0.1.99\n" {
		t.Errorf("version: %q, %v", out, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, "serve", "--enforced", "--addr", "127.0.0.1:0")
	c.Env = append(os.Environ(), "LANDWAITER_HOME="+t.TempDir())
	out, err := c.StderrPipe()
	if err != nil || c.Start() != nil {
		t.Fatal(err)
	}
	var seen string
	for s := bufio.NewScanner(out); !strings.Contains(seen, "gateway listening on ") && s.Scan(); {
		seen += s.Text() + "\n"
	}
	c.Process.Kill()
	c.Wait()
	if !strings.Contains(seen, "gateway listening on ") {
		t.Errorf("serve wrote %q", seen)
	}
	home := t.TempDir()
	if err := tryRun(ctx, bin, "v0.1.99", home); err != nil {
		t.Error(err)
	}
	if err := tryRun(ctx, bin, "v0.1.98", home); err == nil {
		t.Error("accepts another version than the one that was announced")
	}
	os.WriteFile(filepath.Join(home, "policy.json"), []byte("{\"\x1b[2J\": 1}"), 0o600)
	if err := tryRun(ctx, bin, "v0.1.99", home); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("a policy it cannot read: %v", err)
	}
}

func TestBack(t *testing.T) {
	h := t.TempDir()
	Save(h, State{When: time.Now(), Version: "v0.1.12"})
	if s := Back(h, "v0.1.12", "/x/landwaiter"); s != "" {
		t.Errorf("without a previous version: %q", s)
	}
	os.WriteFile(filepath.Join(h, PreviousFile), nil, 0o700)
	if s := Back(h, "v0.1.12", "/x/landwaiter"); !strings.Contains(s, PreviousFile+" to /x/landwaiter") {
		t.Errorf("%q", s)
	}
	if s := Back(h, "v0.1.11", "/x/landwaiter"); s != "" {
		t.Errorf("another version: %q", s)
	}
	Save(h, State{When: time.Now()}) // it ran
	if s := Back(h, "v0.1.12", "/x/landwaiter"); s != "" {
		t.Errorf("a version that works: %q", s)
	}
}
