// Package observe runs an artifact in a throwaway container with decoy
// credentials and a stand-in for the internet, and reports what it did.
//
// It adds evidence for a person. A quiet run never approves anything, because
// software can notice that it is being watched, wait, or need something that
// the container does not have.
package observe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/enforce"
)

//go:embed sandbox.sh
var sandbox []byte

//go:embed sinkhole.py
var sinkhole []byte

//go:embed deps.py
var deps []byte

//go:embed Dockerfile
var dockerfile []byte

// Kind says how to run an artifact.
type Kind string

const (
	NPM    Kind = "npm"
	Wheel  Kind = "wheel"
	Sdist  Kind = "sdist"
	Script Kind = "script"
)

// GuessKind decides from a file name. It returns "" if the name is no help.
func GuessKind(name string) Kind {
	switch {
	case strings.HasSuffix(name, ".whl"):
		return Wheel
	case strings.HasSuffix(name, ".tgz"):
		return NPM
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".zip"):
		return Sdist
	case strings.HasSuffix(name, ".sh"):
		return Script
	}
	return ""
}

// Options describe one observation.
type Options struct {
	Home    string // landwaiter home, for the gateway that fetches dependencies
	Gateway string // gateway image
	Runtime string // optional OCI runtime
	File    string // the artifact on disk
	Name    string // its original file name
	Digest  string // expected digest, if known
	Kind    Kind
	Step    time.Duration // limit for each step
	// Alone runs it without its dependencies, because asking the public
	// registries for them would reveal the names of private packages.
	Alone  bool
	Log    io.Writer // progress, such as npm's messages
	EnvFor func(proxy, caDir, cacheDir string) []string
}

// ErrNeeds means that the artifact was not run because its dependencies could
// not be installed here, for example because it is for another system.
var ErrNeeds = errors.New("could not fetch what the artifact needs, so it was not run")

var reName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$`)

// Run observes one artifact.
func Run(ctx context.Context, o Options) (*Report, error) {
	name := filepath.Base(o.Name)
	if !reName.MatchString(name) {
		name = map[Kind]string{NPM: "artifact.tgz", Script: "artifact.sh"}[o.Kind]
		if name == "" {
			return nil, errors.New("pip needs the artifact's original file name")
		}
	}
	// Under the state directory, which only the user can read, and which Docker
	// must be able to mount for enforced mode anyway.
	dir, err := os.MkdirTemp(filepath.Join(o.Home, "tmp"), "observe-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	digest, err := copyFile(filepath.Join(dir, name), o.File)
	if err != nil {
		return nil, err
	}
	if o.Digest != "" && digest != o.Digest {
		return nil, fmt.Errorf("file is %s, not %s", digest, o.Digest)
	}
	image, err := build(ctx)
	if err != nil {
		return nil, err
	}
	if err := prepare(ctx, o, dir, name, image); err != nil {
		return nil, err
	}

	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	box := "landwaiter-observe-" + hex.EncodeToString(id[:])
	args := []string{"run", "--rm", "--name=" + box, "--network=none", "--dns=127.0.0.1", "--hostname=dev-" + hex.EncodeToString(id[:]), "--read-only", "--cap-drop=ALL",
		// Root needs these to set the stage, trace, answer the network, and look
		// at the result. NET_ADMIN covers only this container's own loopback. The
		// artifact runs as another user, without them.
		"--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--cap-add=KILL", "--cap-add=SYS_PTRACE", "--cap-add=NET_ADMIN", "--cap-add=NET_BIND_SERVICE", "--cap-add=DAC_READ_SEARCH",
		"--security-opt=no-new-privileges", "--pids-limit=512", "--memory=2g", "--memory-swap=2g", "--cpus=2",
		"--tmpfs=/log:mode=0700,size=256m", "--tmpfs=/work:exec,size=1g", "--tmpfs=/tmp:exec,mode=1777,size=256m", "--tmpfs=/home/dev:exec,size=64m",
		"--mount=type=bind,readonly,src=" + dir + ",dst=/in"}
	args = append(args, enforce.NoHostProxy()...)
	if o.Runtime != "" {
		args = append(args, "--runtime="+o.Runtime)
	}
	args = append(args, image, "sh", "/sandbox.sh", string(o.Kind), name, strconv.Itoa(int(o.Step.Seconds())))
	ctx, cancel := context.WithTimeout(ctx, 3*o.Step+time.Minute)
	defer cancel()
	defer exec.Command("docker", "rm", "-f", box).Run()
	out, err := docker(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	r, err := judge(out)
	if err != nil {
		return nil, err
	}
	r.Subject, r.Digest = name, digest
	return r, nil
}

// prepare installs dependencies through the gateway without running any code
// from them or from the artifact.
func prepare(ctx context.Context, o Options, dir, name, image string) error {
	var cmd []string
	switch o.Kind {
	case NPM:
		if o.Alone {
			return nil
		}
		m, _ := json.Marshal(map[string]any{"name": "observe", "private": true})
		if err := os.WriteFile(filepath.Join(dir, "package.json"), m, 0o600); err != nil {
			return err
		}
		// Without its dependencies it may still do what it does on installation.
		// Somebody may be waiting, and some packages need gigabytes.
		cmd = []string{"sh", "-c", `timeout 90 npm install --ignore-scripts --no-audit --no-fund --install-links "$1" || rm -rf node_modules`, "x", "./" + name}
	case Wheel:
		if o.Alone {
			cmd = []string{"pip", "install", "--quiet", "--no-index", "--no-deps", "--ignore-requires-python", "--target=/workspace/py", "./" + name}
			break
		}
		cmd = []string{"sh", "-c", `set -- --quiet --only-binary=:all: --target=/workspace/py "$1"
			timeout 90 pip install "$@" || { rm -rf py; pip install --no-deps --ignore-requires-python "$@"; }`, "x", "./" + name}
	case Sdist:
		if o.Alone {
			return nil
		}
		cmd = []string{"python3", "-I", "/deps.py", name}
	case Script:
		return nil
	default:
		return fmt.Errorf("unknown kind %q", o.Kind)
	}
	code, err := enforce.Run(ctx, enforce.Options{Home: o.Home, Workspace: dir, Scratch: true, Image: image, Gateway: o.Gateway, Runtime: o.Runtime,
		Memory: "2g", Pids: 512, Command: cmd, Out: o.Log}, func(proxy, caDir, cacheDir string) []string {
		// Labelled, so that no agent is told about these downloads as its own.
		return o.EnvFor(strings.Replace(proxy, "//", "//observe:x@", 1), caDir, cacheDir)
	})
	if err == nil && code != 0 {
		err = fmt.Errorf("%w: %s exited with %d", ErrNeeds, cmd[0], code)
	}
	return err
}

func copyFile(dst, src string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), err
}

// judgeVersion changes when judge.go decides differently, or Run starts the sandbox in
// another way.
const judgeVersion = "3"

// Version changes when the sandbox or the rules do, so that old results are not
// reused.
func Version() string {
	sum := sha256.Sum256(slices.Concat(dockerfile, sandbox, sinkhole, deps))
	return image(sum) + "-" + judgeVersion
}

func image(sum [32]byte) string { return hex.EncodeToString(sum[:6]) }

// Prepare builds the sandbox image ahead of the first run.
func Prepare(ctx context.Context) error {
	_, err := build(ctx)
	return err
}

// build makes the sandbox image once per version.
func build(ctx context.Context) (string, error) {
	image := "landwaiter-observe:" + image(sha256.Sum256(slices.Concat(dockerfile, sandbox, sinkhole, deps)))
	if _, err := docker(ctx, nil, "image", "inspect", "-f", "ok", image); err == nil {
		return image, nil
	}
	dir, err := os.MkdirTemp("", "landwaiter-image-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	for n, b := range map[string][]byte{"Dockerfile": dockerfile, "sandbox.sh": sandbox, "sinkhole.py": sinkhole, "deps.py": deps} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return "", err
		}
	}
	_, err = docker(ctx, nil, "build", "-q", "-t", image, dir)
	return image, err
}

func docker(ctx context.Context, in io.Reader, args ...string) (string, error) {
	c := exec.CommandContext(ctx, "docker", args...)
	var out, errb bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = in, &out, &errb
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}
