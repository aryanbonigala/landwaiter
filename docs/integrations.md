# Integrations

What each integration does, and what has actually been tried. Last checked 24 December 2026.

| | Level | Shell traffic goes through the gateway | Bypass attempts refused | Agent told the reason | Tested |
|---|---|---|---|---|---|
| Claude Code plugin | Managed | yes, set at session start | yes | yes | End to end with 2.1.357 on macOS, loaded with `--plugin-dir`. Installing from the marketplace works; a session with that copy has not been tried |
| Codex | Managed | yes, from `config.toml` | yes, once you trust the hooks | yes, once you trust the hooks | Live 0.172.0 sessions on macOS, with the hooks in a project's `.codex/hooks.json` and the environment given on the command line. With trusted hooks, an install was inspected, a harmful script was refused with the reason, and a command that skipped the proxy was denied. Without trust, the script was still refused but without a reason, and the command that skipped the proxy **got through**. The user-level files that `init codex --write` creates were only checked for valid syntax |
| `landwaiter exec` | Managed | yes | no | prints it | End to end |
| `landwaiter run` | Enforced | only route out | not needed | in the tool's output | End to end with Docker on macOS and Linux CI |
| Cursor, Gemini CLI, OpenCode, others | none yet | with `eval "$(landwaiter env)"` before starting them | no | no | Not tested |

## Clients

`test/clients/run.sh` installs a small package with npm, pnpm, Yarn 1 and 4, Bun, pip, uv, pipx, Poetry and Cargo, and fetches files with git, curl and wget. For each it checks that the download was inspected, and that it fails when the gateway is stopped. It runs in CI on Linux and macOS.

## Known gaps in managed mode

- **The PowerShell tool of Claude Code**, which is off unless you turn it on, is checked by the plugin as well. Landwaiter reads these commands as text, knows the usual ways to write them and does not follow what they compute. PowerShell that is started from Bash is not looked into on macOS and Linux. So this prevents mistakes, and is no protection against an agent that hides what it does. PowerShell's own downloads (`Invoke-WebRequest`, `Invoke-RestMethod`, `Start-BitsTransfer`, `Net.WebClient`) do not go through the gateway, so they need your approval, as does an encoded command; in a mode that never asks they are refused. `Invoke-WebRequest` and `Invoke-RestMethod` are allowed if they only ask this computer. npm, npx, pnpm, Yarn, Bun, pip, uv, pipx, Poetry, PDM and Cargo, including commands such as `npm test`, `curl`, `wget`, and `git clone`, `fetch`, `pull`, `submodule`, `ls-remote`, `remote update` and `lfs pull` are refused in this tool unless Claude itself was started with the settings of landwaiter, such as with `landwaiter exec -- claude`. This was tested with constructed events, not in a live session.
- **Go programs on macOS** (`go get`, `gh`, `terraform`) ignore the certificate setting. The gateway passes them through uninspected and logs the host. `gh release download` is refused with advice to use curl.
- **Git over SSH** is refused for repositories you have not listed as trusted.
- **Homebrew, Docker, apt and similar** are not inspected. The agent is told.
- **Claude Code's own sandbox** uses its own proxy. Using both together has not been tested.
- **Existing files**: package-manager caches from before are not reused, but a pnpm store is.
- **wget on Debian 13 and Ubuntu 26.04** needs its certificate setting in a file. Landwaiter supplies one unless you have your own `~/.wgetrc`; then wget downloads fail until you add `ca_certificate = ~/.landwaiter/ca/ca-bundle.pem` with the full path. In enforced mode, use curl.
- `sudo` drops the settings, so `sudo npm install` is refused.

## Facts about hooks worth knowing

Found by testing or in the vendors' documentation:

- Claude Code runs a command whose hook says `ask` without asking, in `bypassPermissions` mode (tested).
- A Claude Code hook that times out lets the command run, unless it sets `"onFailure": "block"`. The plugin sets it (tested).
- `deny` holds in `bypassPermissions` mode (tested).
- Codex ignores `ask` and continues (documented). It calls hooks "a useful guardrail, not a complete enforcement boundary".
