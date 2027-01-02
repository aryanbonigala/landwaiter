# Enforced mode

`landwaiter run` starts two containers. The agent's container is on a Docker network with no route out. The gateway's container is on that network and on the normal one, and is the only thing that can see `~/.landwaiter`. The agent only gets landwaiter's public certificate from there and, with `--branch`, its own clone.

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

- Your workspace at `/workspace`, writable. With `--branch`, which is described below, it is a clone instead. Without it, `.git/hooks` and `.git/config` are not writable. The agent sees a copy of these two, made when it starts. On a Mac it can still change the settings by writing the name in capitals, `.git/CONFIG`. If one of them or `.git` is a link, landwaiter refuses to start. It also refuses if they are more than 1000 files or 16 MB. This prevents accidents, but an agent can still make git on your computer run its programs: it can replace the whole `.git` folder, add a file `.git/commondir` that leads git to other hooks and settings, or create `hooks` or `config` if there was none. After running an agent that you do not trust, do not use git in that folder. Copy the files that you want into a fresh clone, without any `.git` folder in them. Better, start the agent with `--branch` from the first run on.
- No other host files, no Docker socket, no Linux capabilities, no way to gain privileges.
- Downloads from known software hosts, inspected. No uploads, including `git push`, except to hosts in `egress_allow`.
- Git clones with `--depth 1` only, because history is not inspected.

Workspaces that contain your home directory or landwaiter's state, or are inside of the latter, are refused, also if you start landwaiter in such a folder without `--workspace`. Before v0.1.15, folders inside of the state were accepted, and the others were only refused if you gave the full path. A workspace that is itself a link is refused, because an agent could have put it there. Links further up in the path are followed, so do not start landwaiter in a folder inside of another agent's workspace.

## Get the work back as a branch

```sh
landwaiter run --branch agent/fix-login --image my-agent-image -- claude
git diff main...agent/fix-login
```

With `--branch` the agent works in a clone in landwaiter's folder, and your repository is not in its container. It can commit there as usual. When it is done, a container without a network packs the new commits, and git checks them and stores them in your repository as a new branch. Start it in the top folder of a repository that has a commit. Your files, your other branches and your settings stay as they are. Hooks and programs in your own git settings can run as usual.

Git on your computer never runs in the clone once the agent had it, so the agent's hooks and settings have no effect on it. Treat the branch like a pull request from a stranger: read it before you run, build or test anything from it. If you use hooks, filters or an `include.path` that lead to files of the repository, as Husky does, they start the agent's version once you switch to the branch. landwaiter warns if a folder in the last commit looks like a repository of its own, because git commands inside of that folder can start programs. It does not look at earlier commits.

Use it only with a repository that no untrusted agent could write to before, also not with `landwaiter run` without `--branch`. landwaiter runs git in your repository to make the clone, and what such an agent left there could start programs.

- The agent gets the commits of what you have checked out, with all of their history that you have. If a password was ever committed there, the agent can read it. It does not get your other branches, tags, changes that you have not committed, files that were never committed, such as most `.env` files and `node_modules`, or the content of submodules. With Git LFS it gets the pointers and not the files, and files that it adds come back as they are. If the agent uses Git LFS itself, its commits have only pointers, and the content is in its folder.
- You get the new commits of what is checked out at the end. Changes that the agent did not commit, or only staged, become commits of their own. There is no branch if the agent only went back to an earlier commit, left a merge with conflicts open, made a repository without a commit in a subfolder, or left changes to files with a git filter that is set in the clone and fails in the gateway image, for example because its program is not there. A filter that is set outside of the clone, as `git lfs install` does it in the agent's home folder, is not used for these changes: large files then come back whole. Both can also happen to a file that the agent committed just before it ended. If your repository uses Git LFS, look at the branch for large files, and copy new ones from the folder of the agent before a week is over.
- Ignored files, a stash, other branches, repositories inside of the clone and files in the folder of a submodule are not on the branch. They stay in the folder of the agent, which landwaiter names at the end. What the agent wrote outside of `/workspace` is gone. From a week later on, landwaiter deletes the folder while you use `--branch` again. If there was no branch because of an error, it does not delete it. If landwaiter itself was killed before it could collect the work, the folder stays in `~/.landwaiter/tmp` until you delete it, and containers named `landwaiter-…` may still run. It also stays if Docker does not confirm that the containers are gone.
- Everything that the agent's commits add can have up to 2 GB as git packs it. Paths can have 4,096 bytes, and a repository 5 million files and folders, before and after. The space that the agent uses is not limited. Cloning, checking out, packing and storing may take 15 minutes each. Git may use 1 GB of memory for one object, and can need several at once. What git stored from a branch that landwaiter then refuses takes space in your repository until git cleans up. Partial clones are refused.

Do not use git in the folder of the agent on your computer. If landwaiter could not make a branch, you can copy files out of it, without any `.git` folder. To look into it with git, use a container. The `-e` options with an empty value keep the proxies of Docker's own settings, and their passwords, out of it:

```sh
docker run --rm -it --network none --cap-drop ALL --security-opt no-new-privileges --memory 4g --pids-limit 512 --user "$(id -u):$(id -g)" -e HOME=/tmp -e HTTP_PROXY= -e http_proxy= -e HTTPS_PROXY= -e https_proxy= -e FTP_PROXY= -e ftp_proxy= -e ALL_PROXY= -e all_proxy= -e NO_PROXY= -e no_proxy= -v FOLDER:/w -w /w --entrypoint sh landwaiter-gateway
```

## Options

`--gateway-image`, `--memory`, `--pids`, `--env NAME` (repeatable), `--runtime runsc` for gVisor (untested), `--tty=false`, `--branch NAME`.

`test/enforced/run.sh` tries to break out of this setup in about 40 ways and runs in CI. If you find another, please report it: [SECURITY.md](../SECURITY.md).
