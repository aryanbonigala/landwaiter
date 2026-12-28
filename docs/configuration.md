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
  "observe_installs": false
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

Restart with `landwaiter stop && landwaiter start` after a change.

`LANDWAITER_HOME` moves the state directory. `LANDWAITER_ADDR` changes the address (default `127.0.0.1:47615`).

## The daily recheck

In managed mode the running gateway looks up, in OSV, each package this machine has already been given: shortly after start if the last complete recheck is more than 24 hours old, then every 24 hours. You can also run `landwaiter recheck` yourself.

It reports any that are now known malware, with the date they were approved, the digest and the advisory. It knows what was downloaded, not where it is installed. Git repositories, URLs and ordinary files are not looked up. A lookup that fails is listed as not checked. A run in which some lookups failed is retried after an hour and is not treated as complete. The command exits with 1 if it finds malware and 2 if it could not check everything. Newly found malware is logged, and the next agent session is told. Set `recheck` to `false` in the policy to turn the automatic lookup off. Enforced mode does not run it.
