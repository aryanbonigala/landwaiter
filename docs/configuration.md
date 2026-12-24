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
  "recheck": true
}
```

| Field | Meaning |
|---|---|
| `trusted_sources` | Passed through **without inspection**. Must end in `/`. Use it for your own repositories, not for vendors you like. |
| `inspect_hosts` | More hosts to inspect. In enforced mode this also makes them reachable. A leading dot matches subdomains. |
| `egress_allow` | Enforced mode only: hosts reachable without inspection. |
| `intel_required` | If `false`, downloads continue when osv.dev cannot be reached, and the report says the check was skipped. |
| `fresh_hours` | Releases newer than this that run code during installation need review. `0` turns it off. |
| `review_vulnerable` | Stop versions with any known advisory. |
| `max_git_tips` | Most branches and tags one git fetch may request. |
| `recheck` | If `false`, the managed gateway does not recheck past downloads in the background. Default `true`. Ignored in enforced mode. `landwaiter recheck` still works. |

Restart with `landwaiter stop && landwaiter start` after a change.

`LANDWAITER_HOME` moves the state directory. `LANDWAITER_ADDR` changes the address (default `127.0.0.1:47615`).
