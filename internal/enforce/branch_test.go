package enforce

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// repo makes a repository with one commit and returns a function that runs git in it.
func repo(t *testing.T) (string, func(in string, args ...string) string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip(err)
	}
	for k, v := range map[string]string{"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com"} {
		t.Setenv(k, v)
	}
	dir := t.TempDir()
	git := func(in string, args ...string) string {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", dir}, args...)...)
		c.Stdin = strings.NewReader(in)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("", "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(dir, "file"), []byte("one"), 0o644)
	git("", "add", ".")
	git("", "commit", "-q", "-m", "one")
	return dir, git
}

func TestNewWork(t *testing.T) {
	dir, git := repo(t)
	ctx, tmp := context.Background(), t.TempDir()
	git("", "branch", "taken/x")
	git("", "remote", "add", "origin", "https://example.com/mine")
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	for _, tc := range [][3]string{{dir, "taken/x", "exists"}, {dir, "taken", "exists"}, {dir, "Main", "exists"}, {dir, "TAKEN/X/y", "exists"}, {dir, "-x", "name"}, {dir, "a b", "name"}, {dir, "", "name"}, {dir, "head", "name"}, {dir, "x..y", "name"}, {filepath.Join(dir, "sub"), "new", "top folder"}, {t.TempDir(), "new", "not a git repository"}} {
		if _, err := newWork(ctx, io.Discard, tc[0], tmp, tc[1]); err == nil || !strings.Contains(err.Error(), tc[2]) {
			t.Errorf("%q: %v, want %q", tc[1], err, tc[2])
		}
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	git("", "config", "remote.origin.promisor", "true")
	if _, err := newWork(ctx, io.Discard, dir, tmp, "new"); err == nil || !strings.Contains(err.Error(), "partial clone") {
		t.Errorf("partial clone: %v", err)
	}
	git("", "config", "remote.zz.promisor", "no")
	if _, err := newWork(ctx, io.Discard, dir, tmp, "new"); err == nil || !strings.Contains(err.Error(), "partial clone") {
		t.Errorf("partial clone beside an ordinary remote: %v", err)
	}
	git("", "config", "--unset", "remote.origin.promisor")

	os.WriteFile(filepath.Join(dir, "file"), []byte("SECRET"), 0o644)
	git("", "stash")
	stash := git("", "rev-parse", "stash")
	os.WriteFile(filepath.Join(dir, "other"), []byte("not committed"), 0o644)
	t.Setenv("GIT_DIR", filepath.Join(dir, ".git")) // as in a hook
	var log bytes.Buffer
	w, err := newWork(ctx, &log, dir, tmp, "new")
	os.Unsetenv("GIT_DIR")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "not committed") {
		t.Errorf("nothing said about the changes: %q", &log)
	}
	if got := git("", "remote"); got != "origin\nzz" {
		t.Errorf("the repository of the user lost its remote: %q", got)
	}
	c := exec.Command("git", "-C", w.clone(), "cat-file", "-e", stash)
	if c.Run() == nil {
		t.Error("the agent gets the stash")
	}
	b, _ := os.ReadFile(filepath.Join(w.clone(), ".git", "config"))
	if strings.Contains(string(b), filepath.Base(dir)) {
		t.Errorf("the agent sees a path of the host: %s", b)
	}
	if _, err := os.Stat(filepath.Join(w.clone(), ".git", "logs")); err == nil {
		t.Error("the agent sees the log of the clone, which has the path of the host")
	}
	if _, err := os.Stat(filepath.Join(w.clone(), "other")); err == nil {
		t.Error("the agent gets a file that is not committed")
	}
}

func TestOdd(t *testing.T) {
	dir, git := repo(t)
	blob := git("", "hash-object", "-w", "--stdin")
	head := git("", "rev-parse", "HEAD")
	tree := func(entries ...string) string {
		s := ""
		for _, e := range entries {
			if !strings.Contains(e, "\t") {
				e = "100644 blob " + blob + "\t" + e
			}
			s += e + "\n"
		}
		return git(s, "mktree")
	}
	at := func(t, name string) string { return "040000 tree " + t + "\t" + name }
	full := tree("x")
	top := tree(
		at(tree("HEAD", at(full, "objects"), at(full, "refs")), "bare"),
		at(tree("head", at(full, "Objects"), "REFS"), "capitals"),
		at(tree("HEAD", "commondir"), "points"),
		at(tree("HEAD", at(full, "object\u017f"), at(full, "ref\u017f")), "long"), // a Mac takes the long s for an s
		at(tree("HEAD", at(full, "objects")), "Parts"), at(tree(at(full, "refs")), "parts"),
		at(tree("HEAD", at(full, "refs")), "harmless"),
		"160000 commit "+head+"\tnested", "file")
	w := &work{repo: dir, base: head}
	got, err := w.odd(context.Background(), top)
	if want := (oddities{1, "nested", 5, "points"}); err != nil || got != want {
		t.Errorf("got %+v, %v, want %+v", got, err, want)
	}
	w.base = top
	if got, err := w.odd(context.Background(), top); err != nil || got.links != 0 {
		t.Errorf("a known submodule counts as new: %+v, %v", got, err)
	}
	w.base = head
	// Ten levels of ten folders: ten billion files in a few hundred bytes.
	bomb := full
	for range 10 {
		var e []string
		for i := range 10 {
			e = append(e, at(bomb, fmt.Sprint("d", i)))
		}
		bomb = tree(e...)
	}
	if _, err := w.odd(context.Background(), bomb); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("bomb: %v", err)
	}
}

func TestStore(t *testing.T) {
	dir, git := repo(t)
	base := git("", "rev-parse", "HEAD")
	git("", "commit", "-q", "--allow-empty", "-m", "two")
	tip := git("", "rev-parse", "HEAD")
	good := filepath.Join(t.TempDir(), "good")
	git("", "bundle", "create", "-q", good, base+"..HEAD")
	blob := git("x", "hash-object", "-w", "--stdin")
	in := git("100644 blob "+blob+"\tconfig\n", "mktree")
	bad := map[string]string{}
	for name, tree := range map[string]string{"hidden": "040000 tree " + in + "\t.GIT\n", "incomplete": "100644 blob " + blob + "\tx\n"} {
		c := git("", "commit-tree", "-p", base, "-m", "x", git(tree, "mktree"))
		objects := c + "\n" + git("", "rev-parse", c+"^{tree}") + "\n"
		if name == "hidden" {
			objects += in + "\n" + blob + "\n"
		}
		p := filepath.Join(t.TempDir(), "p")
		pack, err := os.ReadFile(p + "-" + git(objects, "pack-objects", "-q", p) + ".pack")
		if err != nil {
			t.Fatal(err)
		}
		bad[name] = "# v2 git bundle\n-" + base + " one\n" + c + " HEAD\n\n" + string(pack)
	}
	git("", "reset", "-q", "--hard", base)
	git("", "reflog", "expire", "--expire=now", "--all")
	git("", "gc", "-q", "--prune=now")
	other, og := repo(t)
	og("", "commit", "-q", "--allow-empty", "-m", "private")
	w := &work{repo: dir, base: base}
	for name, tc := range map[string]struct{ content, err string }{
		"leads to another repository": {"gitdir: " + filepath.Join(other, ".git") + "\n", "no bundle"},
		"empty":                       {"", "no bundle"},
		"no end":                      {"# v2 git bundle\n" + strings.Repeat("x\n", mostHeader), "no bundle"},
		"no commit":                   {"# v2 git bundle\n\nPACK", "no last commit"},
		"option as commit":            {"# v2 git bundle\n--upload-pack=x HEAD\n\n", "no last commit"},
		"hidden repository":           {bad["hidden"], "hasDotgit"},
		"incomplete":                  {bad["incomplete"], "does not accept"},
		"no pack":                     {"# v2 git bundle\n" + tip + " HEAD\n\n", "does not accept"},
	} {
		p := filepath.Join(t.TempDir(), "bundle")
		os.WriteFile(p, []byte(tc.content), 0o600)
		if _, err := w.store(context.Background(), p); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v, want %q", name, err, tc.err)
		}
	}
	if got, err := w.store(context.Background(), good); err != nil || got != tip {
		t.Errorf("good: %q, %v", got, err)
	}
	if got := git("", "for-each-ref", "--format=%(refname)"); got != "refs/heads/main" {
		t.Errorf("storing made a branch: %s", got)
	}
}

func TestRemoveOld(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "state[1]")
	old := time.Now().Add(-keepWork - time.Hour)
	for name, done := range map[string]time.Time{"work-old": old, "work-new": time.Now(), "work-running": {}} {
		sub := filepath.Join(tmp, name, "repo", "sub")
		os.MkdirAll(sub, 0o700)
		os.WriteFile(filepath.Join(sub, "f"), nil, 0o400)
		os.Chmod(sub, 0o500) // like Go's module cache
		t.Cleanup(func() { os.Chmod(sub, 0o700) })
		if mark := filepath.Join(tmp, name, "done"); !done.IsZero() {
			os.WriteFile(mark, nil, 0o600)
			os.Chtimes(mark, done, done)
		}
	}
	removeOld(tmp)
	left, _ := os.ReadDir(tmp)
	if len(left) != 2 || strings.Contains(fmt.Sprint(left), "work-old") {
		t.Errorf("left %v", left)
	}
}
