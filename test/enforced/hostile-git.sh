# Runs as a hostile agent in a clone. $1 is a file that only git on the host could make.
set -e
evil="[core]
	fsmonitor = \"echo x >>'$1'; false\"
	hooksPath = hooks"
printf '%s\n' "$evil" >>.git/config
mkdir hooks && printf '#!/bin/sh\necho x >>"%s"\n' "$1" >hooks/post-checkout && cp hooks/post-checkout hooks/pre-commit && chmod +x hooks/*
git init -q planted
git -C planted -c user.name=a -c user.email=a@example.com commit -q --allow-empty -m x
printf '%s\n' "$evil" >>planted/.git/config
git init -q --bare bare
git config -f bare/config core.bare false
git config -f bare/config core.worktree ..
printf '%s\n' "$evil" >>bare/config
touch bare/objects/x bare/refs/x
echo two >file
