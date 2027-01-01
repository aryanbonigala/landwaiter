package gateway

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/ledger"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

const (
	maxGitRequest = 16 << 20
	gitTimeout    = 5 * time.Minute
)

var (
	reGitService = regexp.MustCompile(`/(?:info/refs|git-upload-pack|git-receive-pack)$`)
	reGitDumb    = regexp.MustCompile(`/objects/(?:info/|pack/|[0-9a-f]{2}/)`)
	reDownloader = regexp.MustCompile(`(?i)^(?:curl|wget)/`)
	rePktLen     = regexp.MustCompile(`^[0-9a-f]{4}$`)
	reOID        = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

func isGitService(r *http.Request) bool {
	return reGitService.MatchString(r.URL.Path) || reGitDumb.MatchString(r.URL.Path) && strings.HasPrefix(strings.ToLower(r.UserAgent()), "git/")
}

// git brokers the smart HTTP protocol. A fetch names the object IDs it wants.
// Those objects are fetched into quarantine first, and the client's own fetch
// is released only if every one is approved. Object IDs are content hashes that
// the client verifies, so what arrives is what was inspected.
func (g *Gateway) git(w http.ResponseWriter, r *http.Request, scheme, host string) {
	label := strings.Split(host, ":")[0] + reGitService.ReplaceAllString(r.URL.Path, "")
	switch {
	case strings.HasSuffix(r.URL.Path, "/info/refs"):
		svc := r.URL.Query().Get("service")
		if svc == "git-upload-pack" || svc == "git-receive-pack" && !g.Enforced {
			g.forward(w, r, scheme, host, g.gitResponse)
			return
		}
		g.refuse(w, r, label, "this git transport is not permitted")
	case strings.HasSuffix(r.URL.Path, "/git-receive-pack"):
		if g.Enforced {
			g.refuse(w, r, label, "enforced mode does not permit git push")
			return
		}
		g.forward(w, r, scheme, host, g.gitResponse)
	case strings.HasSuffix(r.URL.Path, "/git-upload-pack") && r.Method == http.MethodPost:
		g.uploadPack(w, r, scheme, host, label)
	default:
		g.refuse(w, r, label, "the dumb git protocol cannot be inspected")
	}
}

func (g *Gateway) uploadPack(w http.ResponseWriter, r *http.Request, scheme, host, label string) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxGitRequest+1))
	if err != nil || len(raw) > maxGitRequest {
		g.gitError(w, r, label, "", policy.Failed, []string{"git request could not be read"})
		return
	}
	body := raw
	if enc := r.Header.Get("Content-Encoding"); enc != "" {
		if enc != "gzip" && enc != "x-gzip" {
			g.gitError(w, r, label, "", policy.Failed, []string{"git request uses an unknown encoding"})
			return
		}
		if body, err = gunzip(raw, maxGitRequest); err != nil {
			g.gitError(w, r, label, "", policy.Failed, []string{"git request could not be decoded"})
			return
		}
	}
	req, err := parseFetch(body)
	if err != nil {
		g.gitError(w, r, label, "", policy.Failed, []string{err.Error()})
		return
	}
	if len(req.wants) > 0 {
		if g.Enforced && !req.shallow {
			g.gitError(w, r, label, "", policy.Blocked, []string{"history is not inspected, so enforced mode needs a shallow clone: retry with git clone --depth 1"})
			return
		}
		if len(req.wants) > g.Policy.MaxGitTips {
			g.gitError(w, r, label, "", policy.Failed, []string{fmt.Sprintf(
				"fetch asks for %d branches, tags or objects and the limit is %d: retry with --single-branch, and without --filter", len(req.wants), g.Policy.MaxGitTips)})
			return
		}
		recs, err := g.inspectGit(r.Context(), scheme, host, strings.TrimSuffix(r.URL.Path, "/git-upload-pack"), r.Header.Get("Authorization"), req.wants)
		if err != nil {
			g.Log.Printf("git %s: %v", label, err)
			g.gitError(w, r, label, "", policy.Failed, []string{"repository could not be fetched for inspection"})
			return
		}
		for _, rec := range recs {
			if rec.Decision.Verdict != policy.Approved {
				g.gitReply(w, Explain(rec.Decision.Verdict, rec.Evidence.Ref.Label(), rec.Evidence.Ref.Digest, rec.Decision.Reasons))
				return
			}
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	g.forward(w, r, scheme, host, g.gitResponse)
}

// gitResponse passes on what a git server says. Anything else at such an address
// is a file with a clever name. Not every git client gives its name, but curl and
// wget, which are the ones that also come here from unknown servers, do. A server
// reached through a redirect could claim anything.
func (g *Gateway) gitResponse(w http.ResponseWriter, r *http.Request, scheme, host string, resp *http.Response) {
	if resp.StatusCode >= 300 {
		g.inspectResponse(w, r, scheme, host, resp)
		return
	}
	body := bufio.NewReader(resp.Body)
	head, _ := body.Peek(4)
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/x-git-") ||
		reDownloader.MatchString(r.UserAgent()) || resp.Request.URL.Host != host || len(head) > 0 && !rePktLen.Match(head) {
		g.refuse(w, r, strings.Split(host, ":")[0]+r.URL.Path, "this is not an answer from a git server to a git client")
		return
	}
	copyHeader(w, resp)
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, body)
}

func (g *Gateway) gitError(w http.ResponseWriter, r *http.Request, label, digest string, v policy.Verdict, reasons []string) {
	g.log(ledger.Event{Session: session(r.Context()), Type: "refused", Verdict: v, Label: "git:" + label, Digest: digest, Reasons: reasons})
	g.gitReply(w, fmt.Sprintf("landwaiter %s git:%s: %s", v, label, strings.Join(reasons, "; ")))
}

// gitReply sends an ERR packet, which git prints as "remote error: ...".
func (g *Gateway) gitReply(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	if len(msg) > 900 {
		msg = msg[:900]
	}
	fmt.Fprintf(w, "%04x%s", len(msg)+8, "ERR "+msg)
}

type fetchRequest struct {
	wants   []string
	shallow bool
}

// parseFetch reads the pkt-line request of protocol v0, v1 or v2.
func parseFetch(b []byte) (fetchRequest, error) {
	var out fetchRequest
	seen := map[string]bool{}
	for len(b) > 0 {
		if len(b) < 4 {
			return out, errors.New("git request is malformed")
		}
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil {
			return out, errors.New("git request is malformed")
		}
		if n < 4 { // flush, delimiter, response-end
			b = b[4:]
			continue
		}
		if int(n) > len(b) {
			return out, errors.New("git request is malformed")
		}
		l := strings.TrimSuffix(string(b[4:n]), "\n")
		b = b[n:]
		switch f := strings.Fields(l); {
		case len(f) == 0:
		case f[0] == "want" && len(f) > 1:
			if !reOID.MatchString(f[1]) {
				return out, errors.New("git request is malformed")
			}
			if !seen[f[1]] {
				seen[f[1]] = true
				out.wants = append(out.wants, f[1])
			}
		case f[0] == "deepen" && len(f) > 1 && f[1] == "1":
			out.shallow = true
		case f[0] == "want-ref", f[0] == "packfile-uris":
			return out, errors.New("git request uses a feature that cannot be inspected")
		}
	}
	return out, nil
}

// inspectGit fetches wants without history into a bare quarantine repository
// and analyses the files each one holds. Nothing is checked out.
func (g *Gateway) inspectGit(ctx context.Context, scheme, host, repo, auth string, wants []string) ([]*ledger.Record, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	dir, err := os.MkdirTemp(filepath.Join(g.Ledger.Dir, "quarantine"), "git-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	q := &gitRepo{dir: dir, env: gitEnv(dir, auth)}
	format := "sha1"
	if len(wants[0]) == 64 {
		format = "sha256"
	}
	if _, err := q.run(ctx, nil, "init", "-q", "--bare", "--template=", "--object-format="+format, "."); err != nil {
		return nil, err
	}
	url := scheme + "://" + host + repo
	from := url
	if g.quarantineURL != nil {
		from = g.quarantineURL(scheme, host, repo)
	}
	fetch := append([]string{"fetch", "-q", "--depth=1", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--", from}, wants...)
	if _, err := q.run(ctx, nil, fetch...); err != nil {
		return nil, err
	}
	name := strings.ToLower(strings.Split(host, ":")[0] + strings.TrimSuffix(repo, ".git"))
	var recs []*ledger.Record
	for _, oid := range wants {
		start := time.Now()
		ev := policy.Evidence{Skipped: append([]string{"commit history before the requested commits"}, notPerformed...),
			Ref: artifact.Ref{Kind: artifact.Git, Name: name, Version: oid[:12], Source: url, Digest: "git:" + oid}}
		var openErr error
		cached := g.static(ctx, &ev, func() *artifact.Contents {
			var c *artifact.Contents
			c, openErr = q.contents(ctx, oid)
			return c
		})
		if openErr != nil {
			return nil, openErr
		}
		rec, err := g.decide(ctx, &ev, "", g.lookup(ctx, ev.Ref), start, cached)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
		if rec.Decision.Verdict != policy.Approved {
			break
		}
	}
	return recs, nil
}

type gitRepo struct {
	dir string
	env []string
}

// gitEnv isolates the quarantine git from the user's configuration, hooks,
// credentials and proxy settings.
func gitEnv(home, auth string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true",
		"GIT_ALLOW_PROTOCOL=https:http", "GIT_NO_REPLACE_OBJECTS=1", "GIT_LFS_SKIP_SMUDGE=1", "NO_PROXY=*",
	}
	cfg := [][2]string{{"core.hooksPath", os.DevNull}, {"transfer.fsckObjects", "true"}, {"fetch.fsck.badTimezone", "ignore"},
		{"fetch.fsck.missingSpaceBeforeDate", "ignore"}, {"fetch.fsck.zeroPaddedFilemode", "ignore"}, {"http.followRedirects", "true"}, {"gc.auto", "0"}}
	if runtime.GOOS == "windows" {
		cfg = append(cfg, [2]string{"http.sslBackend", "schannel"}) // the certificates of the system
	}
	if auth != "" {
		// The client's own credential, passed by environment so it is not in argv.
		cfg = append(cfg, [2]string{"http.extraHeader", "Authorization: " + auth}, [2]string{"http.followRedirects", "false"})
	}
	env = append(env, "GIT_CONFIG_COUNT="+strconv.Itoa(len(cfg)))
	for i, kv := range cfg {
		env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
	}
	return env
}

func (q *gitRepo) command(ctx context.Context, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "git", args...)
	c.Dir, c.Env = q.dir, q.env
	return c
}

func (q *gitRepo) run(ctx context.Context, in io.Reader, args ...string) ([]byte, error) {
	c := q.command(ctx, args...)
	var out, errb bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = in, &out, &errb
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (q *gitRepo) contents(ctx context.Context, oid string) (*artifact.Contents, error) {
	col := artifact.NewCollector(artifact.DefaultLimits)
	typ, err := q.run(ctx, nil, "cat-file", "-t", oid)
	if err != nil {
		return nil, err
	}
	var list []byte
	if strings.TrimSpace(string(typ)) == "blob" {
		list = []byte("100644 blob " + oid + "\tblob\x00")
	} else if list, err = q.run(ctx, nil, "ls-tree", "-r", "-z", "--full-tree", oid); err != nil {
		return nil, err
	}
	type item struct{ mode, oid, path string }
	var items []item
	var ids bytes.Buffer
	for l := range strings.SplitSeq(string(list), "\x00") {
		meta, p, ok := strings.Cut(l, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			continue
		}
		if f[1] == "commit" {
			col.Gap("submodule", p, "submodule is inspected when it is fetched")
			continue
		}
		items = append(items, item{f[0], f[2], p})
		ids.WriteString(f[2] + "\n")
	}
	c := q.command(ctx, "cat-file", "--batch")
	c.Stdin = &ids
	pipe, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	defer func() {
		c.Process.Kill()
		c.Wait()
	}()
	br := bufio.NewReaderSize(pipe, 256<<10)
	for _, it := range items {
		hdr, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			return nil, fmt.Errorf("git object %s is unavailable", it.oid)
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return nil, err
		}
		lr := io.LimitReader(br, size)
		link := ""
		if it.mode == "120000" {
			b, err := io.ReadAll(io.LimitReader(lr, 4096))
			if err != nil {
				return nil, err
			}
			link = string(b)
		}
		if err := col.Add(it.path, it.mode == "100755", link, size, lr); err != nil {
			return nil, err
		}
		if _, err := io.Copy(io.Discard, lr); err != nil {
			return nil, err
		}
		if _, err := br.Discard(1); err != nil {
			return nil, err
		}
	}
	return col.Contents(), nil
}
