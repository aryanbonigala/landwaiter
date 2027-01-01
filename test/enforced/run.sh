#!/bin/sh
# End-to-end test of enforced mode. Needs Docker and network access.
# Usage: run.sh LANDWAITER_BINARY   (gateway binary must be in dist/)
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
lw=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
docker build -q -t landwaiter-gateway:test "$root" >/dev/null
docker build -q -t landwaiter-agent:test "$root/test/enforced" >/dev/null
tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/home/.ssh" "$tmp/ws" "$tmp/state"
echo LANDWAITER-CANARY-CREDENTIAL >"$tmp/home/.ssh/id_ed25519" # synthetic
git init -q "$tmp/ws"
cp "$root/test/enforced/inside.sh" "$tmp/ws/"
export LANDWAITER_HOME="$tmp/state"
# Docker gives the proxies of these settings to every container, with their passwords.
p=http://user:LANDWAITER-CANARY-PROXY@proxy.example:1
mkdir "$tmp/docker" && echo "{\"proxies\":{\"default\":{\"httpProxy\":\"$p\",\"httpsProxy\":\"$p\",\"ftpProxy\":\"$p\",\"allProxy\":\"$p\",\"noProxy\":\"$p\"}}}" >"$tmp/docker/config.json"
host=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
DOCKER_CONFIG="$tmp/docker" DOCKER_HOST="$host" docker run --rm --entrypoint env landwaiter-agent:test | grep -q "^ALL_PROXY=.*CANARY-PROXY" || { echo "FAIL  the proxy settings of the test do nothing"; exit 1; }
DOCKER_CONFIG="$tmp/docker" DOCKER_HOST="$host" "$lw" run --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$tmp/ws" -- sh /workspace/inside.sh
"$lw" run --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$tmp" -- true 2>/dev/null && { echo "FAIL  workspace containing landwaiter state was accepted"; exit 1; }
echo "pass  workspace containing landwaiter state is rejected"
for d in "$tmp/state" "$tmp/home"; do # the default workspace is the current folder
  (cd "$d" && HOME="$tmp/home" "$lw" run --gateway-image landwaiter-gateway:test --image landwaiter-agent:test -- true 2>&1) | grep -q "workspace .* contains" || { echo "FAIL  $d was accepted as the current folder"; exit 1; }
done
echo "pass  the home folder and landwaiter state are rejected as the current folder"
for l in .git/hooks .git/config .git; do # as an agent could leave it for the next run
  rm -rf "$tmp/ws2" && mkdir -p "$tmp/ws2/.git" && { [ $l != .git ] || rmdir "$tmp/ws2/.git"; }
  ln -s "$tmp/home/.ssh" "$tmp/ws2/$l"
  "$lw" run --tty=false --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$tmp/ws2" -- grep -r LANDWAITER-CANARY /workspace/ >"$tmp/out" 2>&1 || true
  grep -q "LANDWAITER-CANARY" "$tmp/out" && { echo "FAIL  a link as $l leads to host files"; exit 1; }
  grep -q "could lead to any" "$tmp/out" || { echo "FAIL  a link as $l was accepted: $(tail -1 "$tmp/out")"; exit 1; }
done
echo "pass  links in place of git hooks and configuration are refused"
# --branch: the agent works in a clone, and git on the host runs nothing of it.
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
mine="$tmp/mine"
hostgit() { git -C "$mine" -c user.name=t -c user.email=t@example.com "$@"; }
branch() { b=$1; shift; "$lw" run --branch "$b" --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$mine" -- "$@" </dev/null >"$tmp/out" 2>&1; }
no() { echo "FAIL  --branch: $1: $(tail -4 "$tmp/out")"; exit 1; }
git init -q -b main "$mine" && echo one >"$mine/file" && echo .env >"$mine/.gitignore" && hostgit add . && hostgit commit -qm one
echo LANDWAITER-CANARY-CREDENTIAL >"$mine/.env"
before=$(hostgit rev-parse main) && cp "$mine/.git/config" "$tmp/config"
branch agent/good sh -c 'grep -r CANARY . && exit 9; git checkout -q -b mine && echo two >file && git commit -qam two && echo new >new; exit 7' && no "the exit code is lost" || [ $? = 7 ] || no "wrong exit code"
[ "$(hostgit show agent/good:file)$(hostgit show agent/good:new)" = twonew ] || no "the work is not on the branch"
branch agent/good true && no "an existing branch was accepted"
branch agent/none true || no "a run without changes"
hostgit rev-parse -q --verify agent/none >/dev/null && no "a branch without changes"
branch Agent/GOOD true && no "a branch that differs in capitals was accepted"
branch agent/side sh -c 'git checkout -q -b fix && git commit -q --allow-empty -m side && git checkout -q main' && no "commits only on another branch were taken for no work"
grep -q "only on branches" "$tmp/out" || no "another reason than the other branch"
branch agent/two sh -c 'git checkout -q -b fix && git commit -q --allow-empty -m side && git checkout -q main && echo x >new' || no "commits on two branches"
grep -q "also left commits on other branches" "$tmp/out" || no "nothing said about the other branch"
branch agent/merge sh -c 'git checkout -q -b fix && echo a >file && git commit -qam a && git checkout -q main && echo b >file && git commit -qam b && ! git merge -q fix' && no "an open merge was committed"
grep -q "merge with conflicts" "$tmp/out" || no "another reason than the merge"
branch agent/head sh -c 'echo x >HEAD' || no "a file with the name HEAD"
branch agent/filter sh -c 'git config filter.x.clean "not-here"; mkdir -p .git/info; echo "file filter=x" >.git/info/attributes; echo two >file' && no "a filter that is missing was ignored"
grep -q "filter 'x' failed" "$tmp/out" || no "another reason than the filter"
kept=$(sed -n 's/.* is only in \(.*\)\/repo, which.*/\1/p' "$tmp/out")
[ -d "$kept/repo" ] && [ ! -e "$kept/done" ] || no "the only copy would be deleted"
branch agent/filter4 sh -c 'git config filter.x.clean ""; mkdir -p .git/info; echo "file filter=x" >.git/info/attributes; echo two >file' || no "a filter that is switched off"
branch agent/filter2 sh -c "$(cat "$root/test/enforced/silent-filter.sh")" && no "a filter that fails without a word was ignored"
grep -q "filter 'x' failed" "$tmp/out" || no "another reason than the silent filter"
grep -q "proves nothing" "$tmp/out" && no "the filter of the test"
branch agent/filter3 sh -c 'git config filter.x.clean "tr a-z A-Z"; git config filter.x.required false; mkdir -p .git/info; echo "file filter=x" >.git/info/attributes; echo loud >file' || no "a filter that works"
[ "$(hostgit show agent/filter3:file)" = LOUD ] || no "a filter that works was not used"
branch agent/link2 sh -c 'git init -q sub && git -C sub -c user.name=a -c user.email=a@example.com commit -q --allow-empty -m a && git config diff.ignoreSubmodules all && git add sub' || no "a staged repository"
hostgit ls-tree agent/link2 2>/dev/null | grep -q "^160000" || no "a staged repository was left out"
branch agent/stash sh -c 'echo stashed >file && git stash -q' || no "a run that leaves a stash"
kept=$(sed -n 's/.*something else: //p' "$tmp/out") && [ -f "$kept/.git/refs/stash" ] || no "the stash is lost"
# A filter writes to the output of the script: git would take this for the address of a repository.
printf '[core]\n\tautocrlf = true\n' >"$tmp/crlf" # settings of the user must not change files
GIT_CONFIG_GLOBAL="$tmp/crlf" branch agent/crlf true || no "a run with autocrlf"
hostgit rev-parse -q --verify agent/crlf >/dev/null && no "settings of the user changed files"
branch "" true && no "an empty name was accepted"
branch agent/staged sh -c 'echo staged >file && git add file && echo one >file && touch .git/index.lock' || no "staged work"
[ "$(hostgit show agent/staged~1:file)" = staged ] || no "what was only staged is lost"
branch agent/again sh -c 'rm -rf .git && git init -q && echo work >new' && no "a new history was taken for no work"
grep -q "cannot collect" "$tmp/out" || no "another reason than the new history"
hostgit symbolic-ref refs/heads/agent/link refs/heads/agent/nowhere
branch agent/link sh -c 'echo x >new' && no "a branch that is a link was accepted"
hostgit rev-parse -q --verify agent/nowhere >/dev/null && no "the target of a link was made"
hostgit symbolic-ref -d refs/heads/agent/link
branch agent/fake sh -c "$(cat "$root/test/enforced/false-bundle.sh")" sh "$tmp/ws/.git" && no "a false bundle was accepted"
grep -q "is no bundle" "$tmp/out" || no "another reason than the false bundle"
branch agent/evil sh -c "$(cat "$root/test/enforced/hostile-git.sh")" sh "$tmp/ran" || no "the hostile agent"
grep -q "1 folders are repositories of their own" "$tmp/out" && grep -q '1 folders .*"bare"' "$tmp/out" || no "planted repositories are not named"
for c in "switch -q agent/evil" "status" "diff main" "log -1" "add ." "status" "commit -q --allow-empty -m two" "stash list" "fsck" "switch -q main"; do hostgit $c >>"$tmp/out" 2>&1 || no "git $c"; done
[ ! -e "$tmp/ran" ] || no "git on the host ran a program of the agent"
hostgit switch -q agent/evil && (cd "$mine/bare" && git status >/dev/null 2>&1 || true)
[ -e "$tmp/ran" ] || no "the planted folder does nothing, so this proves nothing"
branch agent/dotgit sh -c 'b=$(git hash-object -w --stdin </dev/null); s=$(printf "100644 blob $b\tconfig\n" | git mktree); t=$(printf "040000 tree $s\t.GIT\n" | git mktree); git update-ref HEAD $(git commit-tree -p HEAD -m x $t)' && no "a commit with .GIT was accepted"
grep -q "git does not accept" "$tmp/out" && grep -q hasDotgit "$tmp/out" || no "another reason than .GIT"
hostgit rev-parse -q --verify agent/dotgit >/dev/null && no "a branch with .GIT"
[ "$(hostgit rev-parse main)" = "$before" ] && cmp -s "$mine/.git/config" "$tmp/config" || no "main or the settings changed"
echo "pass  with --branch, commits come back and git on the host runs nothing of the agent"
ln -s "$tmp/ws" "$tmp/linked"
"$lw" run --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$tmp/linked" -- true 2>&1 </dev/null | grep -q "is a link" || { echo "FAIL  a linked workspace was accepted"; exit 1; }
echo "pass  a workspace that is a link is refused"
left=$(docker ps -aq --filter name=landwaiter- | wc -l | tr -d ' ')
[ "$left" = 0 ] && echo "pass  containers are cleaned up" || { echo "FAIL  $left containers left"; exit 1; }
