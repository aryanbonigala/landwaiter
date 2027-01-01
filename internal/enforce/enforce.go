// Package enforce runs an agent in a container whose only way out is the gateway.
//
// The container sits on an internal Docker network with no route to the
// internet. A second container runs the gateway with a foot in both networks.
// Policy, ledger, approvals and the CA key are mounted only there.
package enforce

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/private"
)

// Options configure one confined run.
type Options struct {
	Home      string // landwaiter home on the host
	Workspace string
	Scratch   bool   // landwaiter made the workspace, in its own folder
	Branch    string // if set, the agent works in a clone, and its commits come back as this branch
	Image     string // agent image
	Gateway   string // gateway image
	Runtime   string // optional OCI runtime, such as runsc
	Memory    string
	Pids      int
	Env       []string // names or NAME=value given to the agent, by explicit choice
	TTY       bool
	Command   []string
	Out       io.Writer // receives all output if set, and the command gets no input
}

// Port is where the gateway listens inside the internal network.
const Port = "47615"

func docker(ctx context.Context, args ...string) (string, error) {
	c := exec.CommandContext(ctx, "docker", args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// NoHostProxy are options for docker run that keep the proxies in the settings of Docker
// out of a container. Docker adds them to each one by itself, with their passwords.
func NoHostProxy() (args []string) {
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY"} {
		args = append(args, "-e", n+"=", "-e", strings.ToLower(n)+"=")
	}
	return args
}

// Run starts the pair of containers and returns the command's exit code.
func Run(ctx context.Context, o Options, envFor func(proxy, caDir, cacheDir string) []string) (code int, err error) {
	if len(o.Command) == 0 {
		return 1, errors.New("no command given")
	}
	ws, err := filepath.Abs(o.Workspace)
	if err != nil {
		return 1, err
	}
	named := ws
	if ws, err = filepath.EvalSymlinks(ws); err != nil {
		return 1, err
	}
	if st, err := os.Lstat(named); err != nil {
		return 1, err
	} else if st.Mode()&os.ModeSymlink != 0 {
		return 1, fmt.Errorf("the workspace %q is a link to %q. An agent that could write to the folder above may have made it. If you did, give the second path with --workspace", named, ws)
	}
	home, err := filepath.Abs(o.Home)
	if err != nil {
		return 1, err
	}
	if home, err = filepath.EvalSymlinks(home); err != nil {
		return 1, err
	}
	for _, p := range []string{ws, home} {
		if strings.ContainsAny(p, ",\"\r\n") { // Docker would read another path
			return 1, fmt.Errorf("the path of a folder to mount has a comma, a quotation mark or a line break: %q", p)
		}
	}
	if private.Holds(ws, home) || private.Holds(ws, o.Home) || !o.Scratch && private.Holds(home, ws) {
		return 1, fmt.Errorf("workspace %s contains or is part of landwaiter's own state, so the agent could change it", ws)
	}
	if u, err := os.UserHomeDir(); err != nil {
		if !o.Scratch {
			return 1, fmt.Errorf("cannot tell whether the workspace contains your home directory: %w", err)
		}
	} else if private.Holds(ws, u) {
		return 1, fmt.Errorf("workspace %s contains your home directory, including its credentials", ws)
	}
	own, err := os.MkdirTemp(filepath.Join(home, "tmp"), "git-*")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(own)
	var w *work
	if o.Branch != "" {
		if w, err = newWork(ctx, os.Stderr, ws, filepath.Join(home, "tmp"), o.Branch); err != nil {
			return 1, err
		}
		ws = w.clone()
	}
	started := false
	var git []string
	if w == nil { // git on the host never runs in a clone
		if git, err = copyGit(ws, own); err != nil {
			return 1, err
		}
	}
	var id [6]byte
	if _, err := rand.Read(id[:]); err != nil {
		return 1, err
	}
	name := "landwaiter-" + hex.EncodeToString(id[:])
	gw := name + "-gw"

	user := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	hard := []string{"--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=" + user, "--pids-limit=" + strconv.Itoa(o.Pids), "--memory=" + o.Memory}

	// shell starts a shell in the workspace, without a network.
	shell := func(suffix string) []string {
		a := append([]string{"run", "--rm", "--init", "--name=" + name + suffix, "--network=none", "--log-driver=none", "--read-only", "--tmpfs=/tmp", "-e", "HOME=/tmp", "-e", "GIT_CONFIG_NOSYSTEM=1",
			"--mount=type=bind,src=" + ws + ",dst=/workspace", "--workdir=/workspace", "--entrypoint=sh"}, append(hard, NoHostProxy()...)...)
		if o.Runtime != "" {
			a = append(a, "--runtime="+o.Runtime)
		}
		return append(a, o.Gateway)
	}

	defer func() {
		// The caller's context may be over; cleanup still has to happen.
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		docker(cctx, "rm", "-f", name)
		docker(cctx, "rm", "-f", gw)
		docker(cctx, "network", "rm", name)
		if w == nil {
			return
		}
		if !started {
			os.RemoveAll(w.dir)
			return
		}
		if !gone(name) {
			code, err = max(code, 1), errors.Join(err, fmt.Errorf("cannot tell whether the container %s has stopped, so its work in %s is not collected. Do not use git there", name, ws))
			return
		}
		terr := w.take(os.Stderr, shell("-pack"))
		if terr != nil {
			code, err = max(code, 1), errors.Join(err, terr)
		}
		remove(name + "-pack")                 // if it ran out of time
		if terr == nil && gone(name+"-pack") { // otherwise the clone has the only copy
			w.done()
		}
	}()
	if w != nil {
		cctx, cancel := context.WithTimeout(ctx, stepTime)
		_, err := docker(cctx, append(shell("-files"), "-c", checkout)...)
		cancel()
		if err != nil {
			remove(name + "-files")
			return 1, err
		}
	}
	if _, err := docker(ctx, "network", "create", "--internal", name); err != nil {
		return 1, err
	}
	args := append([]string{"create", "--name=" + gw, "--read-only", "--tmpfs=/tmp",
		"--mount=type=bind,src=" + home + ",dst=/landwaiter", "-e", "LANDWAITER_HOME=/landwaiter"}, hard...)
	args = append(args, o.Gateway, "serve", "--enforced", "--addr=0.0.0.0:"+Port)
	if _, err := docker(ctx, args...); err != nil {
		return 1, err
	}
	if _, err := docker(ctx, "network", "connect", "--alias=gateway", name, gw); err != nil {
		return 1, err
	}
	if _, err := docker(ctx, "start", gw); err != nil {
		return 1, err
	}
	if err := waitReady(ctx, gw); err != nil {
		return 1, err
	}
	// The container's DNS would otherwise be a way out, so names are fixed.
	ip, err := docker(ctx, "inspect", "-f", `{{(index .NetworkSettings.Networks "`+name+`").IPAddress}}`, gw)
	if err != nil || ip == "" {
		return 1, fmt.Errorf("gateway has no address on the internal network: %v", err)
	}

	args = append([]string{"run", "--rm", "--init", "--name=" + name, "--network=" + name, "--dns=127.0.0.1", "--add-host=gateway:" + ip,
		"--mount=type=bind,src=" + ws + ",dst=/workspace", "--workdir=/workspace", "--tmpfs=/home/agent:exec,mode=1777", "-e", "HOME=/home/agent",
		"--mount=type=bind,readonly,src=" + filepath.Join(home, "ca", "ca.pem") + ",dst=/etc/landwaiter/ca.pem",
		"--mount=type=bind,readonly,src=" + filepath.Join(home, "ca", "ca-bundle.pem") + ",dst=/etc/landwaiter/ca-bundle.pem"}, hard...)
	// Git runs these on the host later, so the agent must not write them.
	for _, p := range git {
		args = append(args, "--mount=type=bind,readonly,src="+filepath.Join(own, filepath.Base(p))+",dst=/workspace/"+p)
	}
	args = append(args, NoHostProxy()...) // what follows can set them again
	for _, e := range append(envFor("http://gateway:"+Port, "/etc/landwaiter", "/home/agent/.cache"), o.Env...) {
		args = append(args, "-e", e)
	}
	if o.Runtime != "" {
		args = append(args, "--runtime="+o.Runtime)
	}
	args = append(args, "-i")
	if o.TTY {
		args = append(args, "-t")
	}
	args = append(append(args, o.Image), o.Command...)
	c := exec.CommandContext(ctx, "docker", args...)
	started = true
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if o.Out != nil {
		c.Stdin, c.Stdout, c.Stderr = nil, o.Out, o.Out
	}
	err = c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

func remove(container string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	docker(ctx, "rm", "-f", container)
}

// gone reports whether Docker says that there is no such container.
func gone(container string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		if out, err := docker(ctx, "container", "ls", "--all", "--quiet", "--filter=name=^/?"+container+"$"); err == nil && out == "" {
			return true
		}
		time.Sleep(time.Second)
	}
	return false
}

func waitReady(ctx context.Context, gw string) error {
	for range 100 {
		c := exec.CommandContext(ctx, "docker", "exec", gw, "landwaiter", "status", "--quiet", "--addr=127.0.0.1:"+Port)
		c.Stdout, c.Stderr = io.Discard, io.Discard
		if c.Run() == nil {
			return nil
		}
		if up, err := docker(ctx, "inspect", "--format={{.State.Running}}", gw); err == nil && strings.TrimSpace(up) == "false" {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	// It logs to stderr, which docker passes on as such.
	logs, _ := exec.CommandContext(ctx, "docker", "logs", "--tail=20", gw).CombinedOutput()
	return fmt.Errorf("the gateway container did not start. If landwaiter was updated, rebuild its image, see docs/enforced.md. It said: %s", bytes.TrimSpace(logs))
}
