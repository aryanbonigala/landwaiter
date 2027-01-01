package enforce

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	mostBundle = 2 << 30            // bytes of new commits that are taken over
	mostHeader = 1 << 20            // bytes before the pack in a bundle
	mostFiles  = 5_000_000          // on the branch: a small commit can name billions
	mostPath   = 4096               // bytes of a path on the branch
	mostNames  = 64 << 20           // bytes of paths that are remembered
	stepTime   = 15 * time.Minute   // for each of cloning, packing and storing
	keepWork   = 7 * 24 * time.Hour // for the clone, after the agent is done
)

// work is a clone of a repository that an agent works in. What an agent can write to can
// make git run programs in too many ways to prevent them, so git on the host never runs
// in the clone once the agent had it. A container packs the new commits, and the
// repository takes them over like those of a stranger, after git has checked them.
type work struct {
	repo, branch, base string
	dir                string // of landwaiter: the clone, the bundle and the mark that the agent is done
}

func (w *work) clone() string { return filepath.Join(w.dir, "repo") }

// hostGit prepares git on the host in a repository of the user, with the user's settings.
func hostGit(ctx context.Context, dir string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	for _, kv := range os.Environ() {
		switch k, _, _ := strings.Cut(strings.ToUpper(kv), "="); k {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
			"GIT_NAMESPACE", "GIT_PREFIX", "GIT_SHALLOW_FILE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE": // they name another repository than dir
		default:
			c.Env = append(c.Env, kv)
		}
	}
	c.Env = append(c.Env, "GIT_OPTIONAL_LOCKS=0", "GIT_DEFAULT_REF_FORMAT=files") // the git of the agent can be older
	switch args[0] {
	case "index-pack", "rev-list", "ls-tree": // these read what the agent made
		// A few bytes can describe an object of many gigabytes, which git makes in memory.
		c.Env = append(c.Env, "GIT_ALLOC_LIMIT=1g")
	}
	killAll(c)
	c.WaitDelay = 5 * time.Second
	return c
}

func gitIn(ctx context.Context, dir string, args ...string) (string, error) {
	c := hostGit(ctx, dir, args...)
	var out bytes.Buffer
	errb := &tail{}
	c.Stdout, c.Stderr = &out, errb
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return "", fmt.Errorf("git %s: %w: %q", args[0], err, strings.TrimSpace(string(errb.b)))
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

// taken returns an existing branch that the new one would touch. On many disks two names
// that differ only in capitals are one file.
func taken(ctx context.Context, repo, branch string) (string, error) {
	all, err := gitIn(ctx, repo, "for-each-ref", "--format=%(refname)", "refs/heads/")
	if err != nil {
		return "", err
	}
	// A branch can also be a link to one that is not there, which the list leaves out.
	if _, err := gitIn(ctx, repo, "symbolic-ref", "-q", "refs/heads/"+branch); err == nil {
		return branch, nil
	}
	b := fold(branch)
	for ref := range strings.Lines(all) {
		name := strings.TrimPrefix(strings.TrimSuffix(ref, "\n"), "refs/heads/")
		if o := fold(name); o == b || strings.HasPrefix(o, b+"/") || strings.HasPrefix(b, o+"/") {
			return name, nil
		}
	}
	return "", nil
}

// fold makes names equal that a disk without capitals takes for the same.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for n := unicode.SimpleFold(r); n != r; n = unicode.SimpleFold(n) {
			least = min(least, n)
		}
		return least
	}, s)
}

// newWork clones the current commit of repo to a folder in tmp, without its files.
func newWork(ctx context.Context, log io.Writer, repo, tmp, branch string) (*work, error) {
	ctx, cancel := context.WithTimeout(ctx, stepTime)
	defer cancel()
	if _, err := gitIn(ctx, repo, "check-ref-format", "refs/heads/"+branch); err != nil || strings.HasPrefix(branch, "-") || strings.EqualFold(branch, "HEAD") {
		return nil, fmt.Errorf("%q cannot be the name of a branch", branch)
	}
	top, err := gitIn(ctx, repo, "rev-parse", "--show-cdup")
	if err != nil {
		return nil, err
	}
	if top != "" {
		return nil, errors.New("--branch works with a whole repository: start it in the top folder")
	}
	if _, err := gitIn(ctx, repo, "rev-parse", "--verify", "HEAD^{commit}"); err != nil {
		return nil, fmt.Errorf("--branch needs a repository with a commit: %w", err)
	}
	// git config fails if there is no such setting.
	part, _ := gitIn(ctx, repo, "config", "--get", "extensions.partialclone")
	promisors, _ := gitIn(ctx, repo, "config", "--type=bool", "--get-regexp", `^remote\..*\.promisor$`)
	if part != "" || strings.Contains(promisors+"\n", " true\n") {
		return nil, errors.New("--branch does not work with a partial clone, because objects are missing. git fetch --refetch --no-filter gets them, then remove the settings remote.*.promisor, remote.*.partialclonefilter and extensions.partialclone")
	}
	if old, err := taken(ctx, repo, branch); err != nil {
		return nil, err
	} else if old != "" {
		return nil, fmt.Errorf("the branch %q exists already, or its name is too close to that of the new one", old)
	}
	if left, err := gitIn(ctx, repo, "status", "--porcelain"); err != nil {
		return nil, err
	} else if left != "" {
		fmt.Fprintln(log, "landwaiter: you have changes that are not committed. The agent does not see them.")
	}
	go removeOld(tmp) // this can take long, and a later run goes on with it
	w := &work{repo: repo, branch: branch}
	if w.dir, err = os.MkdirTemp(tmp, "work-*"); err != nil {
		return nil, err
	}
	// --no-local leaves out what no branch has, such as a stash, and shares no files. The
	// files are made in a container, because filters of the user would change them.
	_, err = gitIn(ctx, repo, "clone", "-q", "--no-local", "--no-checkout", "--single-branch", "--no-tags", "--origin=origin", "--template=", ".", w.clone())
	if err == nil {
		// The address is a path of the host. An agent needs a name to commit.
		for _, a := range [][]string{{"remote", "remove", "origin"}, {"config", "user.name", "agent"}, {"config", "user.email", "agent@localhost"}} {
			if _, err = gitIn(ctx, w.clone(), a...); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = os.RemoveAll(filepath.Join(w.clone(), ".git", "logs")) // the path again
	}
	if err == nil {
		w.base, err = gitIn(ctx, w.clone(), "rev-parse", "--verify", "HEAD^{commit}")
	}
	if err != nil {
		os.RemoveAll(w.dir)
		return nil, err
	}
	return w, nil
}

// Both scripts run in a container. In the second one the settings are the agent's and may
// start programs.
const (
	checkout = `git reset -q --hard`
	pack     = `set -e
g() { git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c commit.gpgSign=false -c user.name=landwaiter -c user.email=landwaiter@localhost "$@"; }
rm -f .git/*.lock # of a git that was interrupted: nothing else runs here
find .git/refs -name '*.lock' -exec rm -f {} +
open=$(g ls-files --unmerged)
[ -z "$open" ] || { echo "a merge with conflicts is not finished" >&2; exit 1; }
# Git goes on without a filter that fails, such as one in a language that is not here,
# and may say nothing. Settings in the environment come before those of the clone.
g config --name-only --get-regexp '^filter\..*\.(clean|process)$' >/tmp/filters || true
n=0
while IFS= read -r key; do
	[ -n "$(g config --get "$key")" ] || continue # switched off
	export "GIT_CONFIG_KEY_$n=${key%.*}.required" "GIT_CONFIG_VALUE_$n=true"
	n=$((n+1))
done </tmp/filters
export GIT_CONFIG_COUNT=$n
staged() { ! g diff --cached --quiet --ignore-submodules=none; }
! staged || g commit -q --no-verify -m "Changes that the agent staged" >&2
g add -A >&2
! staged || g commit -q --no-verify -m "Changes that the agent did not commit" >&2
new=$(g rev-list -n 1 "$1..HEAD") # on its own line, so that an error stops the script
other=$(g rev-list -n 1 --branches --not HEAD "$1" --) # a file can have the name HEAD
[ -n "$new" ] || { [ -z "$other" ] || exit 5; exit 3; }
g bundle create -q - "$1..HEAD"
[ -z "$other" ] || exit 4`

	// How it ends, apart from errors.
	nothing, othersToo, onlyOthers = 3, 4, 5
)

// take brings the commits of the agent to the repository as a new branch. args starts a
// shell in a container.
func (w *work) take(log io.Writer, args []string) error {
	fail := func(err error) error {
		return fmt.Errorf("%w. There is no new branch. The work of the agent is only in %s, which stays until you delete it. Do not use git there, see docs/enforced.md", err, w.clone())
	}
	bundle := filepath.Join(w.dir, "bundle")
	defer os.Remove(bundle)
	code, err := w.pack(bundle, args)
	switch {
	case err != nil:
		return fail(fmt.Errorf("cannot collect the commits of the agent: %w", err))
	case code == onlyOthers:
		return fail(errors.New("the agent left commits only on branches that it had not checked out at the end"))
	case code == nothing:
		fmt.Fprintf(log, "landwaiter: what the agent had checked out at the end has no new commits or changes, so there is no branch. Its folder stays for a week, in case it left something else: %s\n", w.clone())
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), stepTime) // also after an interrupted run
	defer cancel()
	tip, err := w.store(ctx, bundle)
	if err != nil {
		return fail(err)
	}
	found, err := w.odd(ctx, tip)
	if err != nil {
		return fail(fmt.Errorf("cannot read the files of the agent: %w", err))
	}
	count, err := gitIn(ctx, w.repo, "rev-list", "--count", w.base+".."+tip)
	if err != nil {
		return fail(err)
	}
	if old, err := taken(ctx, w.repo, w.branch); err != nil {
		return fail(err)
	} else if old != "" {
		return fail(fmt.Errorf("there is a branch %q now", old))
	}
	// The zeros make git refuse if the branch exists.
	if _, err := gitIn(ctx, w.repo, "update-ref", "--no-deref", "-m", "landwaiter run", "refs/heads/"+w.branch, tip, strings.Repeat("0", len(tip))); err != nil {
		return fail(err)
	}
	fmt.Fprintf(log, "landwaiter: the work of the agent is on the new branch %s (commits: %s). Treat it like a pull request from a stranger, and read it before you run it:\n  git diff %s %s\n", w.branch, count, w.base[:12], tip[:12])
	if code == othersToo {
		fmt.Fprintln(log, "landwaiter: the agent also left commits on other branches. They are only in its folder.")
	}
	if found.links > 0 {
		fmt.Fprintf(log, "landwaiter: %d folders are repositories of their own that the agent added or changed, such as %q. Their content is not on the branch.\n", found.links, found.link)
	}
	if found.bares > 0 {
		fmt.Fprintf(log, "landwaiter: %d folders on the branch look like repositories without a work tree, such as %q. Git commands inside of them can start programs that their files name. To prevent that everywhere: git config --global safe.bareRepository explicit\n", found.bares, found.bare)
	}
	fmt.Fprintf(log, "landwaiter: the folder of the agent stays for a week, with what is not on the new branch, such as ignored files, a stash and other branches. Do not use git there: %s\n", w.clone())
	return nil
}

// done starts the time after which the clone is deleted. It stays for a while: the agent
// may have left something in a stash, on other branches, in ignored files or in
// repositories inside of it.
func (w *work) done() { os.WriteFile(filepath.Join(w.dir, "done"), nil, 0o600) }

// pack writes what the container prints to a file and returns how the script ended.
func (w *work) pack(bundle string, args []string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), stepTime)
	defer cancel()
	f, err := os.OpenFile(bundle, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	c := exec.CommandContext(ctx, "docker", append(args, "-c", pack, "sh", w.base)...)
	c.WaitDelay = 5 * time.Second
	errb := &tail{}
	c.Stderr = errb
	out, err := c.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := c.Start(); err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(out, mostBundle+1))
	if err == nil && n > mostBundle {
		err = errors.New("they are larger than 2 GB")
	}
	if err != nil {
		cancel()
		c.Wait()
		return 0, err
	}
	err = c.Wait()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= nothing && ee.ExitCode() <= onlyOthers {
		return ee.ExitCode(), f.Close()
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %q", err, strings.TrimSpace(string(errb.b)))
	}
	return 0, f.Close()
}

// store puts the commits of a bundle into the repository, without a branch, and returns
// the last one. It does what git fetch does, but git fetch takes a file that is no bundle
// for the address of a repository, and checks the objects of a bundle only since 2.46.
func (w *work) store(ctx context.Context, bundle string) (string, error) {
	f, err := os.Open(bundle)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r := bufio.NewReader(io.LimitReader(f, mostHeader))
	tip, size := "", int64(0)
	for i := 0; ; i++ {
		l, err := r.ReadString('\n')
		if err != nil || i == 0 && l != "# v2 git bundle\n" && l != "# v3 git bundle\n" {
			return "", errors.New("what the container of the agent printed is no bundle of commits")
		}
		size += int64(len(l))
		if l == "\n" {
			break
		}
		if id, ok := strings.CutSuffix(l, " HEAD\n"); ok {
			tip = id
		}
	}
	if len(tip) != len(w.base) || strings.Trim(tip, "0123456789abcdef") != "" {
		return "", errors.New("the bundle of the agent has no last commit")
	}
	if _, err := f.Seek(size, io.SeekStart); err != nil {
		return "", err
	}
	c := hostGit(ctx, w.repo, "index-pack", "--stdin", "--fix-thin", "--strict", "--threads=1")
	errb := &tail{}
	c.Stdin, c.Stderr = f, errb
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return "", fmt.Errorf("git does not accept the commits of the agent: %w: %q", err, strings.TrimSpace(string(errb.b)))
	}
	// Everything that the commits need has to be there, or the branch would be broken.
	if _, err := gitIn(ctx, w.repo, "rev-list", "--objects", "--quiet", tip, "--not", w.base, "--all"); err != nil {
		return "", fmt.Errorf("the commits of the agent are not complete: %w", err)
	}
	return gitIn(ctx, w.repo, "rev-parse", "--verify", tip+"^{commit}")
}

// oddities are counts of folders with one example each.
type oddities struct {
	links int // repositories that are new or at another commit than before
	link  string
	bares int // folders with what git looks for in a repository
	bare  string
}

func (w *work) odd(ctx context.Context, commit string) (found oddities, err error) {
	old, size := map[string]string{}, 0
	err = w.files(ctx, w.base, func(about, name string) error {
		if strings.HasPrefix(about, "160000 ") {
			old[name] = about
		}
		return nil
	})
	if err != nil {
		return found, err
	}
	has := map[string]int{}
	err = w.files(ctx, commit, func(about, name string) error {
		if strings.HasPrefix(about, "160000 ") {
			if old[name] != about {
				found.links++
				found.link = name
			}
			return nil
		}
		bit := 0
		switch fold(path.Base(name)) {
		case fold("head"):
			bit = head
		case fold("objects"):
			bit = objects
		case fold("refs"):
			bit = refs
		case fold("commondir"):
			bit = common
		default:
			return nil
		}
		d := fold(path.Dir(name))
		if has[d] == 0 {
			if size += len(d); size > mostNames {
				return errors.New("too many folders look like repositories")
			}
		}
		before := has[d]
		has[d] |= bit
		if !bare(before) && bare(has[d]) {
			found.bares++
			found.bare = path.Dir(name)
		}
		return nil
	})
	return found, err
}

// What a folder has.
const head, objects, refs, common = 1, 2, 4, 8

func bare(has int) bool {
	return has&head != 0 && (has&common != 0 || has&objects != 0 && has&refs != 0)
}

// files calls each for all files and folders of a commit.
func (w *work) files(ctx context.Context, commit string, each func(about, name string) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := hostGit(ctx, w.repo, "ls-tree", "-r", "-t", "-z", commit)
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	s := bufio.NewScanner(out)
	s.Buffer(nil, mostPath+200)
	s.Split(func(b []byte, end bool) (int, []byte, error) {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return i + 1, b[:i], nil
		}
		return 0, nil, nil
	})
	n := 0
	for err == nil && s.Scan() {
		if n++; n > mostFiles {
			err = fmt.Errorf("more than %d files", mostFiles)
			break
		}
		about, name, _ := strings.Cut(s.Text(), "\t")
		if len(name) > mostPath {
			err = fmt.Errorf("a path longer than %d bytes", mostPath)
			break
		}
		err = each(about, name)
	}
	if err == nil {
		err = s.Err()
	}
	if err != nil {
		cancel()
		c.Wait()
		return err
	}
	return c.Wait()
}

// removeOld deletes clones whose agents were done a week ago.
func removeOld(tmp string) {
	all, _ := os.ReadDir(tmp)
	for _, e := range all {
		dir := filepath.Join(tmp, e.Name())
		st, err := os.Lstat(filepath.Join(dir, "done"))
		if !strings.HasPrefix(e.Name(), "work-") || err != nil || time.Since(st.ModTime()) < keepWork {
			continue
		}
		repo := filepath.Join(dir, "repo")
		if os.RemoveAll(repo) != nil { // folders can be read-only, such as Go's module cache
			filepath.WalkDir(repo, func(p string, d fs.DirEntry, _ error) error {
				if d != nil && d.IsDir() {
					os.Chmod(p, 0o700)
				}
				return nil
			})
			if os.RemoveAll(repo) != nil {
				continue // the mark has to stay
			}
		}
		os.RemoveAll(dir)
	}
}

// tail keeps the end of what is written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - 1000; n > 0 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}
