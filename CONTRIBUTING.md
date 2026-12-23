# Contributing

Thank you for helping. The most useful contributions are missed malware, false alarms and new bypasses.

```sh
go test -race ./...
go vet ./... && gofmt -l .
test/enforced/run.sh "$(go env GOPATH)/bin/landwaiter"   # needs Docker, see docs/enforced.md
```

## Rules

- **Rules describe behaviour, not samples.** A rule that matches one family's variable name will not catch the next one.
- **Every rule needs a fixture that should match and evidence that ordinary software does not.** Run `bench/benign.py` and include the numbers.
- **Use only the `tune` half of the malware benchmark** when writing rules. Do not look at `holdout` samples.
- **No live malware in this repository**, its issues or its pull requests. Fixtures use reserved names such as `example.invalid` and do nothing if run.
- Bump `analyze.Version` when a rule changes, so that cached results are discarded.

## Code

- Prefer the standard library. A new dependency needs a reason in the pull request.
- An error in a check is a failed check. Never return "clean" because something went wrong.
- Text that reaches an agent must not contain anything an artifact chose, except through `safeLabel`.
- State limits plainly in the docs. If something is untested, say so.

Commits should each be one complete change with a message that explains why. By contributing you agree to license your work under Apache 2.0.
