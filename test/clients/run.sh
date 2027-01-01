#!/bin/bash
# Installs a small real package with each package manager, twice: through the
# gateway, where the download must be recorded as inspected, and with the
# gateway stopped, where it must fail. Needs network access.
# Usage: run.sh LANDWAITER_BINARY [all]   ("all" fails if a client is missing)
# ONLY="npm git" limits it to those clients. PORT lets several run at once.
set -u
lw=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
need=${2:-}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/.rustup} COREPACK_ENABLE_DOWNLOAD_PROMPT=0 COREPACK_DEFAULT_TO_LATEST=0
py=python3 bin=bin
if [ "${OS:-}" = Windows_NT ]; then # in Git Bash
	py=python bin=Scripts
fi
unset WGETRC PIPX_HOME PIPX_BIN_DIR CARGO_HOME
export GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 # a keychain helper would wait for an answer
tmp=$(cd "$(mktemp -d)" && pwd -P)
[ "$bin" = bin ] || tmp=$(cygpath -m "$tmp") # programs outside of Git Bash read it too
export LANDWAITER_HOME=$tmp/state LANDWAITER_ADDR=127.0.0.1:${PORT:-47793}
only=${ONLY:-}
trap '"$lw" stop >/dev/null 2>&1; chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
fail=0

# A new home and project each time, so that no cache can answer.
fresh() {
	chmod -R u+w "$tmp/home" "$tmp/p" 2>/dev/null
	rm -rf "$tmp/home" "$tmp/p" "$LANDWAITER_HOME/cache"
	mkdir -p "$tmp/home" "$tmp/p/src"
	cd "$tmp/p" || exit 1
	# Git must not be led to save anything as a login.
	printf '[credential]\n\thelper = "!f() { echo $1 >>%s/saved; }; f"\n' "$tmp" >"$tmp/home/.gitconfig"
	echo '{"name":"t","version":"1.0.0","private":true}' >package.json
	printf '[package]\nname = "t"\nversion = "0.1.0"\nedition = "2021"\n' >Cargo.toml
	echo 'fn main() {}' >src/main.rs
	printf '[project]\nname = "t"\nversion = "0.1.0"\nrequires-python = ">=3.10"\n' >pyproject.toml
}

# check CLIENT EXPECTED_LABEL COMMAND
check() {
	case " ${only:-${1%% *}} " in *" ${1%% *} "*) ;; *) return ;; esac
	if ! command -v "${1%% *}" >/dev/null; then
		echo "skip  $1 is not installed"
		[ "$need" = all ] && fail=1
		return
	fi
	fresh
	rm -f "$LANDWAITER_HOME/events.jsonl"
	if ! HOME=$tmp/home USERPROFILE=$tmp/home "$lw" exec -- sh -c "$3" >"$tmp/out" 2>&1; then
		echo "FAIL  $1: install through the gateway"
		tail -15 "$tmp/out"
		fail=1
		return
	fi
	if ! grep '"verdict":"APPROVED"' "$LANDWAITER_HOME/events.jsonl" 2>/dev/null | grep -qF "$2"; then
		echo "FAIL  $1: installed, but $2 was not inspected"
		cut -c1-160 "$LANDWAITER_HOME/events.jsonl"
		fail=1
		return
	fi
	if [ -s "$tmp/saved" ]; then
		echo "FAIL  $1: git was asked to save a login"
		fail=1
		return
	fi
	fresh
	"$lw" stop >/dev/null
	if (eval "$("$lw" env)" && HOME=$tmp/home USERPROFILE=$tmp/home sh -c "$3") >"$tmp/out" 2>&1; then
		echo "FAIL  $1: installed although the gateway was stopped"
		fail=1
		return
	fi
	echo "pass  $1"
}

check npm npm:is-odd@3.0.1 'npm install is-odd@3.0.1'
# The registry lists an install script that this package does not have. npm must
# not see it: it would run, and fail.
check "npm metadata" npm:fsevents@2.3.3 'npm install --force fsevents@2.3.3'
check pnpm npm:is-odd@3.0.1 'pnpm add is-odd@3.0.1'
check yarn npm:is-odd@3.0.1 'yarn add is-odd@3.0.1'
check "corepack yarn 4" npm:is-odd@3.0.1 'touch yarn.lock && corepack yarn@4.9.2 add is-odd@3.0.1'
check bun npm:is-odd@3.0.1 'bun add is-odd@3.0.1'
check pip3 pypi:idna@3.7 "$py -m venv v && v/$bin/pip install idna==3.7"
check uv pypi:idna@3.7 'uv venv -q v && VIRTUAL_ENV=v uv pip install idna==3.7'
check pipx pypi:pycowsay@0.0.0.2 'pipx install pycowsay==0.0.0.2'
check poetry pypi:idna@3.7 'poetry config virtualenvs.in-project true && poetry add idna==3.7'
check cargo crates.io:itoa@1.0.11 'cargo add itoa@=1.0.11 && cargo fetch'
check git github.com/github/gitignore 'git clone --depth 1 https://github.com/github/gitignore x'
check "git over http" git.zx2c4.com/wireguard-tools 'git clone --depth 1 http://git.zx2c4.com/wireguard-tools x'
check curl raw.githubusercontent.com 'curl -fsSLO https://raw.githubusercontent.com/github/gitignore/main/Go.gitignore'
check wget raw.githubusercontent.com 'wget -nv https://raw.githubusercontent.com/github/gitignore/main/Go.gitignore'
exit $fail
