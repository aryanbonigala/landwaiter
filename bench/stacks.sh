#!/bin/sh
# Installs popular stacks with everything they depend on, through a gateway.
# Random samples of packages miss what a framework brings along: v0.1.5 refused
# Next.js, and Expo because of one of its dependencies. Install scripts do not run.
# Fails if one of them is stopped. Usage: stacks.sh LANDWAITER_BINARY
lw=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
tmp=$(mktemp -d)
# Its own state and port, so that it never touches the user's.
export LANDWAITER_HOME="$tmp/home" LANDWAITER_ADDR="${LANDWAITER_ADDR:-127.0.0.1:47698}"
trap '"$lw" stop; rm -rf "$tmp"' EXIT
{
  while read -r line; do echo "npm $line"; done <<'N'
expo expo-router expo-sqlite react-native-reanimated react-native-worklets
next react react-dom tailwindcss @tailwindcss/postcss shadcn
vite @vitejs/plugin-react vitest jsdom @testing-library/react
@angular/cli @angular/core @angular/build
nuxt vue pinia
@sveltejs/kit svelte astro
@nestjs/cli @nestjs/core @nestjs/platform-express typeorm
storybook @storybook/react-vite
eslint typescript-eslint prettier jest ts-jest webpack webpack-cli
express mongoose prisma @prisma/client passport socket.io
electron-builder electron-updater @electron/rebuild
@aws-sdk/client-s3 aws-cdk-lib serverless firebase firebase-admin
ai openai @anthropic-ai/sdk langchain @modelcontextprotocol/sdk
N
  while read -r line; do echo "pip $line"; done <<'P'
django djangorestframework celery
fastapi[standard] sqlalchemy alembic pydantic-settings
jupyterlab pandas scikit-learn matplotlib
langchain langchain-openai langgraph chromadb
streamlit gradio
openai anthropic mcp litellm
pytest black ruff mypy tox pre-commit
boto3 awscli ansible
P
} | xargs -P 4 -L 1 sh -c '
  lw=$1 tmp=$2 kind=$3; shift 3
  dir=$(mktemp -d "$tmp/s.XXXXXX"); cd "$dir" || exit
  if [ "$kind" = npm ]; then
    echo "{}" > package.json
    "$lw" exec -- npm install --ignore-scripts --legacy-peer-deps --no-audit --no-fund --cache "$dir/c" "$@" > log 2>&1
  else
    "$lw" exec -- python3 -m pip download -q --no-cache-dir --only-binary :all: --python-version 3.12 -d files "$@" > log 2>&1
  fi
  # npm goes on without an optional package, so look for refusals as well.
  if [ $? = 0 ] && ! grep -qE "^(REVIEW|BLOCK|ANALYSIS)" log; then echo "ok      $kind $*"; else echo "STOPPED $kind $*"; grep -hE "^(REVIEW|BLOCK|ANALYSIS)|ERROR|npm error" log | head -3 | cut -c1-220; fi
  rm -rf "$dir"
' _ "$lw" "$tmp" | tee "$tmp/all"
ok=$(grep -c '^ok' "$tmp/all") bad=$(grep -c '^STOPPED' "$tmp/all")
echo "$ok installed, $bad stopped"
[ "$bad" = 0 ] && [ "$ok" -gt 0 ]
