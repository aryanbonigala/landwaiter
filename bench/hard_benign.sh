#!/bin/sh
# Benign software that resembles malware: heavy install scripts, installers and
# repositories full of agent configuration. Goes through a running gateway.
# Usage: hard_benign.sh LANDWAITER_BINARY
lw=$1
tmp=$(mktemp -d)
# Its own state and port, so that it never touches the user's.
export LANDWAITER_HOME="$tmp/home" LANDWAITER_ADDR="${LANDWAITER_ADDR:-127.0.0.1:47699}"
trap '"$lw" stop; rm -rf "$tmp"' EXIT
npm="esbuild sharp electron puppeteer playwright cypress husky core-js bcrypt sqlite3 better-sqlite3 canvas node-sass prisma @prisma/engines nx @swc/core protobufjs ngrok node-pty keytar @sentry/cli bun deno msw dtrace-provider fsevents cpu-features ssh2 usb robotjs"
git="anthropics/skills anthropics/claude-code openai/codex obra/superpowers modelcontextprotocol/servers github/spec-kit vercel/next.js langchain-ai/langchain pallets/flask expressjs/express junegunn/fzf nvm-sh/nvm ohmyzsh/ohmyzsh blender/blender-addons swisskyrepo/PayloadsAllTheThings"
urls="https://sh.rustup.rs https://astral.sh/uv/install.sh https://bun.sh/install https://deno.land/install.sh https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh https://get.docker.com https://claude.ai/install.sh https://ollama.com/install.sh https://install.python-poetry.org"
{
  for p in $npm; do echo "npm $p"; done
  for r in $git; do echo "git $r"; done
  for u in $urls; do echo "url $u"; done
} | xargs -P 6 -L 1 sh -c '
  lw=$1 tmp=$2 kind=$3 what=$4
  log="$tmp/$(echo "$what" | tr "/:" "__")"
  case $kind in
    npm) u=$(curl -sf "https://registry.npmjs.org/$what/latest" | python3 -c "import json,sys;print(json.load(sys.stdin)[\"dist\"][\"tarball\"])"); set -- curl -sf -o /dev/null "$u" ;;
    git) set -- git clone -q --depth 1 "https://github.com/$what" "$log.repo" ;;
    url) set -- curl -sfL -o /dev/null "$what" ;;
  esac
  if "$lw" exec -- "$@" >/dev/null 2>"$log"; then echo "ok      $kind $what"; else echo "STOPPED $kind $what: $(grep -E "^(REVIEW|BLOCK|ANALYSIS)" "$log" | sed "s/.*\]: //" | head -1)$(grep -v "^$" "$log" | head -1 | cut -c1-160)"; fi
  rm -rf "$log.repo"
' _ "$lw" "$tmp" | sort
