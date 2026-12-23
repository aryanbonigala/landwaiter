# Security policy

## Reporting a vulnerability

Please use [private vulnerability reporting](https://github.com/aryanbonigala/landwaiter/security/advisories/new), not a public issue. Include how to reproduce it. I aim to reply within three days and to agree on a disclosure date with you. There is no bounty.

## What counts

- Refused or uninspected bytes reach a client through the gateway.
- Something approved is not what was inspected.
- Escape from enforced mode, or access from it to host files, approvals or keys.
- An artifact that runs code, or writes outside the quarantine, while it is being inspected.
- Artifact text that reaches an agent as if landwaiter had written it.
- The gateway exposing credentials from requests it handles.

Please report these as normal issues:

- Malware that passes the rules. Use the *Missed malware* template. Link to a public report and **do not attach samples**.
- Ways for an agent to evade *managed* mode. It is [documented as bypassable](docs/threat-model.md#how-managed-mode-can-be-bypassed), but easy ones are worth closing.

## Supported versions

Only the latest release, until 1.0.
