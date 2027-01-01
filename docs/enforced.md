# Enforced mode

`landwaiter run` starts two containers. The agent's container is on a Docker network with no route out. The gateway's container is on that network and on the normal one, and is the only thing that can see `~/.landwaiter`.

```sh
git clone https://github.com/aryanbonigala/landwaiter && cd landwaiter
arch=$(go env GOARCH)
CGO_ENABLED=0 GOOS=linux go build -trimpath -o dist/landwaiter-linux-$arch ./cmd/landwaiter
docker build -t landwaiter-gateway .

cd ~/code/my-project
landwaiter run --image my-agent-image -- claude
```

`my-agent-image` is any image with your agent and its tools installed.

The agent needs to reach its model provider, which is not a download host. Allow it in `~/.landwaiter/policy.json`:

```json
{ "egress_allow": ["api.anthropic.com"] }
```

and pass its credential on purpose: `--env ANTHROPIC_API_KEY`. Nothing else from your environment is passed. Anything running in the container can use that credential, so use one with a spending limit.

## What the agent gets

- Your workspace at `/workspace`, writable, except `.git/hooks` and `.git/config`. The agent sees a copy of these two, made when it starts. If one of them or `.git` is a link, landwaiter refuses to start. It also refuses if they are more than 1000 files or 16 MB. This prevents accidents, but an agent can still make git on your computer run its programs: it can replace the whole `.git` folder, add a file `.git/commondir` that leads git to other hooks and settings, or create `hooks` or `config` if there was none. After running an agent that you do not trust, do not use git in that folder. Copy the files that you want into a fresh clone.
- No other host files, no Docker socket, no Linux capabilities, no way to gain privileges.
- Downloads from known software hosts, inspected. No uploads, including `git push`, except to hosts in `egress_allow`.
- Git clones with `--depth 1` only, because history is not inspected.

Workspaces that contain your home directory or landwaiter's state, or are inside of the latter, are refused, also if you start landwaiter in such a folder without `--workspace`. Before v0.1.15, folders inside of the state were accepted, and the others were only refused if you gave the full path. Do not start landwaiter in a folder that an agent could have replaced with a link, such as a subfolder of its workspace: landwaiter follows it.

## Options

`--gateway-image`, `--memory`, `--pids`, `--env NAME` (repeatable), `--runtime runsc` for gVisor (untested), `--tty=false`.

`test/enforced/run.sh` tries to break out of this setup in about 35 ways and runs in CI. If you find another, please report it: [SECURITY.md](../SECURITY.md).
