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
"$lw" run --gateway-image landwaiter-gateway:test --image landwaiter-agent:test --workspace "$tmp/ws" -- sh /workspace/inside.sh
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
left=$(docker ps -aq --filter name=landwaiter- | wc -l | tr -d ' ')
[ "$left" = 0 ] && echo "pass  containers are cleaned up" || { echo "FAIL  $left containers left"; exit 1; }
