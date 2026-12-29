# Configuration

`~/.landwaiter/policy.json`. Every field is optional. An unknown field or invalid value is an error, and the gateway will not start with it.

```json
{
  "trusted_sources": ["github.com/your-name/"],
  "inspect_hosts": ["packages.example.com"],
  "egress_allow": ["api.anthropic.com"],
  "intel_required": true,
  "fresh_hours": 48,
  "review_vulnerable": false,
  "max_git_tips": 64,
  "recheck": true,
  "observe": false,
  "observe_installs": false,
  "update_after_days": 7
}
```

| Field | Meaning |
|---|---|
| `trusted_sources` | Passed through **without inspection**. Must end in `/`. Use it for your own repositories, not for vendors you like. |
| `inspect_hosts` | More hosts to inspect. Registries from your npm, Yarn, Bun, pip, uv and Poetry settings are found without this. List one here if you also want its package names looked up in OSV, for example because it mirrors a public registry. In enforced mode this also makes them reachable. A package that names another one on such a host is not stopped for that. A leading dot matches subdomains. |
| `egress_allow` | Enforced mode only: hosts reachable without inspection. |
| `intel_required` | If `false`, downloads continue when osv.dev cannot be reached, and the report says the check was skipped. |
| `fresh_hours` | Releases newer than this that run code during installation need review. `0` turns it off. |
| `review_vulnerable` | Stop versions with any known advisory. |
| `max_git_tips` | Most branches and tags one git fetch may request. |
| `recheck` | If `false`, the managed gateway does not recheck past downloads in the background. Default `true`. Ignored in enforced mode. `landwaiter recheck` still works. |
| `observe` | If `true`, downloads that need review are run in a sandbox right after they are refused. Default `false`, because it executes them on your machine. Needs Docker. Ignored in enforced mode. [Details](observe.md#running-it-automatically) |
| `observe_installs` | Strict mode. If `true`, a package that runs code during installation, or a downloaded script, is first run in a sandbox, and the install waits for the result. Default `false`. Needs Docker. Ignored in enforced mode. [Details](observe.md#strict-mode) |
| `update_after_days` | How many days a release of landwaiter has to be public before the managed gateway installs it, up to 365. Default `7`. `0` turns updates off. Ignored in enforced mode. [Details](#updates) |

Restart with `landwaiter stop && landwaiter start` after a change.

`LANDWAITER_HOME` moves the state directory. `LANDWAITER_ADDR` changes the address (default `127.0.0.1:47615`).

## Updates

A minute after its start, and then once a day, the managed gateway asks GitHub for the releases of landwaiter. It takes the newest one that is above its own version and that has been public, with the same file, for `update_after_days`. The clock of GitHub counts for this. Then it

1. downloads the file for your system, from GitHub only, and compares its SHA-256 digest with the one GitHub lists,
2. starts the new version once, as a second gateway with a copy of your policy,
3. keeps the old program as `~/.landwaiter/previous-version` and puts the new one in its place,
4. restarts when nothing has been downloaded for 30 seconds and no sandbox run is under way, or after 12 hours at the latest.

If a step fails, the version you have stays and keeps working. The gateway tries again after four hours. `landwaiter status` gives the reason, and the next agent session is told if a release was found but could not be installed. The usual reason is that you may not write to the folder of the program, for example `/usr/local/bin`. Move landwaiter to a folder of your own, or run `sudo env LANDWAITER_HOME="$HOME/.landwaiter" landwaiter update`.

`landwaiter update` installs the newest release at once. The hooks let an agent run it only with your approval. To go back, run `landwaiter stop`, move `~/.landwaiter/previous-version` to the place of the program and set `update_after_days` to `0`. Do not copy it over the program, because macOS stops a program that is changed while it runs. Landwaiter does not go back by itself. If a new version passes the trial but the gateway does not start with it afterwards, agents cannot download anything, and the message says how to go back.

**What this trusts:** the GitHub account of this project. Somebody who takes it over could publish a harmful version with a digest that fits. The week is there so that this can be noticed first. The update does not check the build attestation; you can do that yourself with `gh attestation verify`.

**What it does not update:** copies from a package manager or built from source (a copy from `go install …@latest` has the version of a release and is updated), the Claude Code plugin, and enforced mode. Enforced mode uses the program that you start it with. Versions before v0.1.11 cannot update themselves.

## The daily recheck

In managed mode the running gateway looks up, in OSV, each package this machine has already been given: shortly after start if the last complete recheck is more than 24 hours old, then every 24 hours. You can also run `landwaiter recheck` yourself.

It reports any that are now known malware, with the date they were approved, the digest and the advisory. It knows what was downloaded, not where it is installed. Git repositories, URLs and ordinary files are not looked up. A lookup that fails is listed as not checked. A run in which some lookups failed is retried after an hour and is not treated as complete. The command exits with 1 if it finds malware and 2 if it could not check everything. Newly found malware is logged, and the next agent session is told. Set `recheck` to `false` in the policy to turn the automatic lookup off. Enforced mode does not run it.
