# Contributing

Thank you for helping. You do not have to write code: a clear report of missed malware or a false alarm is worth as much as a patch.

| You want to | Do this |
|---|---|
| Report missed malware, a false alarm or a bug | [Open an issue](https://github.com/aryanbonigala/landwaiter/issues/new/choose) |
| Ask a question or discuss an idea | [Start a discussion](https://github.com/aryanbonigala/landwaiter/discussions) |
| Report a vulnerability | [Report it privately](SECURITY.md) |
| Fix something small | Open a pull request |
| Change behaviour, add a rule or a dependency | Open an issue first, so that you don't build something that won't be merged |

[How landwaiter is built](docs/architecture.md) and the [threat model](docs/threat-model.md) explain why things are the way they are.

## Understand what you submit

This is a security tool. People run it between the internet and their credentials, so every line needs a person who understands it.

- **Be ready to explain your change.** In review I will ask why it works, what happens when it fails, and how someone could get around it.
- **AI tools are allowed, but you are the author.** Use them as much as you like, as long as you understand what you are building. Read, run and test what they produce before you submit it.
- **Write the issue, the description and your replies yourself.** Rough English is fine. Pasted AI answers are not.
- **Don't send reports you have not reproduced.** That includes output from scanners and AI reviews.

I close pull requests whose author cannot explain them. You are welcome to come back once you can.

## Set up

You need Go 1.27 or later. Docker is needed for enforced mode and `observe`, Python 3 for the benchmarks.

```sh
git clone https://github.com/aryanbonigala/landwaiter && cd landwaiter
go build -o dist/landwaiter ./cmd/landwaiter
go test -race ./...
go test ./internal/analyze  # time limits, not checked with -race
go vet ./... && gofmt -l .
```

To try your build without touching your own setup, give it a separate folder and port:

```sh
export LANDWAITER_HOME=$(mktemp -d) LANDWAITER_ADDR=127.0.0.1:47700
dist/landwaiter exec -- npm install is-odd
dist/landwaiter stop
```

If you change one of these, run its test too:

| Changed | Test |
|---|---|
| The gateway or the environment settings | `test/clients/run.sh dist/landwaiter` |
| Enforced mode | `test/enforced/run.sh dist/landwaiter`, after the build steps in [docs/enforced.md](docs/enforced.md) |
| `observe` | `python3 test/observe/run.py dist/landwaiter`, after the same steps |
| Detection rules | `python3 bench/benign.py --binary dist/landwaiter --out benign.jsonl` |

## Detection rules

- **Describe behaviour, not samples.** A rule that matches one family's variable name will not catch the next one.
- **Show both sides.** Add a fixture that should match, and numbers from `bench/benign.py` showing that ordinary software does not.
- **Use only the `tune` half of the malware benchmark.** Do not look at `holdout` samples.
- **Never add live malware** to this repository, its issues or its pull requests. Fixtures use reserved names such as `example.invalid` and do nothing if run.
- **Bump `analyze.Version`** when a rule changes, so that cached results are discarded.

## Code

- Prefer the standard library. A new dependency needs a reason.
- An error in a check is a failed check. Never return "clean" because something went wrong.
- Text that reaches an agent must not contain anything an artifact chose, except through `safeLabel`.
- State limits plainly in the docs. If something is untested, say so.

## Pull requests

1. Fork the repository and branch from `main`.
2. Keep it to one change. A small pull request gets a better review.
3. Write commit messages that say what changed and why, for example `fix: stop git from saving the proxy label as a login`.
4. Fill in the template and make sure CI passes.
5. I review it, and merge it as a single commit.

This is a one-person project, so a reply can take a few days. By contributing you agree to license your work under [Apache 2.0](LICENSE) and to follow the [code of conduct](CODE_OF_CONDUCT.md).
