# landwaiter

**Inspects what your AI agent downloads before your agent can use it.**

You tell Claude Code or Codex to "find a library and set it up". It runs `npm install`, `git clone` and `curl | sh` on your machine, faster than you can check any of it. Landwaiter sits in that path. It holds each download, looks inside, and passes on the same bytes only if they satisfy your policy. If they don't, nothing reaches your disk and the agent is told why, so it can pick something else.

A *landwaiter* was the customs officer who examined goods as they came ashore.

> [!IMPORTANT]
> This is early software (v0.1). It stops a lot of known malware and some unknown malware. It does not make installing things safe, and it says so in every report. Read [what it does not do](#what-it-does-not-do) before you rely on it.

```text
$ landwaiter exec -- curl -fsSL https://raw.githubusercontent.com/aryanbonigala/landwaiter/main/demo/not-really-malware.sh
curl: (22) The requested URL returned error: 403

Landwaiter refused at least one download, so it did not reach this machine:
BLOCKED https://raw.githubusercontent.com/…/not-really-malware.sh [sha256:d8c34856…]: code that runs during
installation collects credentials or the whole environment and can send it over the network.
```

That is real output, shortened. [The full demo](demo/README.md) includes what Claude Code did with a refusal.

## How it works

```mermaid
flowchart LR
  A[Agent's shell<br/>npm, pip, uv, cargo, git, curl] -->|HTTPS proxy| G[Gateway on your machine]
  G --> Q[Hold and hash]
  Q --> I[Open and inspect<br/>never executed]
  Q --> O[Malware lookup<br/>name and version only]
  I --> P{Policy<br/>fixed rules}
  O --> P
  P -->|approved: same bytes| A
  P -->|refused: reason| A
```

Most tools in this area read the *command* an agent types, or look up the package name. Landwaiter works on the *bytes*, which has three consequences:

- **Transitive dependencies and nested installs are covered.** An `npm install` buried in a Makefile goes through the same gateway, without anyone having to recognise the command.
- **Nothing can be swapped between the check and the install.** The bytes that were inspected are the bytes that are delivered. For git, the approval is for the exact commit ID, which git verifies itself.
- **It fails closed.** If the gateway is down, a scan crashes or the malware feed is unreachable, the download fails.

No language model takes part in a decision. The rules are fixed and the worst single fact decides.

## Install

With Go 1.27 or later:

```sh
go install github.com/aryanbonigala/landwaiter/cmd/landwaiter@latest
```

Without Go, take the file for your system from the [releases page](https://github.com/aryanbonigala/landwaiter/releases) (macOS and Linux, Intel and ARM). Check that GitHub built it from this repository, then put it on your `PATH` as `landwaiter`:

```sh
gh attestation verify landwaiter-darwin-arm64 --repo aryanbonigala/landwaiter
chmod +x landwaiter-darwin-arm64 && mv landwaiter-darwin-arm64 /usr/local/bin/landwaiter
```

This is an early version. Read [what it does not do](#what-it-does-not-do) before you rely on it.

**Claude Code**

```sh
claude plugin marketplace add aryanbonigala/landwaiter
claude plugin install landwaiter@landwaiter
```

Start a new session. That is all.

**Codex**

```sh
landwaiter init codex --write
```

Then start Codex, run `/hooks` and trust the hooks. Codex ignores them until you do. Downloads are still inspected without the hooks, but Codex is not told why one was refused, and nothing stops it from going around the gateway.

**Any other tool, or your own terminal**

```sh
landwaiter exec -- npm install express
```

### Try it

This script is harmless, but it looks like a credential stealer:

```sh
landwaiter exec -- curl -fsSL https://raw.githubusercontent.com/aryanbonigala/landwaiter/main/demo/not-really-malware.sh
```

## Three levels of protection

| Level | How | Can a hostile or confused agent get around it? |
|---|---|---|
| **Advisory** | You or the agent run `landwaiter scan` | Yes. It is only advice. |
| **Managed** | Claude Code plugin, Codex hooks, `landwaiter exec` | **Yes, with effort.** It catches ordinary installs, including nested ones, and refuses obvious bypasses. But the agent runs as you, so a determined one can evade it. |
| **Enforced** | `landwaiter run` | Not by any route we have tested. The agent runs in a container whose only network route is the gateway. Policy, approvals and keys stay outside. A container is still not a perfect boundary. |

```sh
# Needs Docker, and a gateway image you build once: see docs/enforced.md
landwaiter run --image my-agent-image -- claude
```

[Which integrations do what, and what has been tested](docs/integrations.md) · [Enforced mode](docs/enforced.md)

## What it checks

- **Known malware:** [OSV](https://osv.dev), which includes the OpenSSF malicious-packages feed.
- **Code that runs by itself:** npm lifecycle scripts and what they import, `setup.py`, `build.rs`, `.pth` files.
- **What that code does:** reading credentials, collecting the environment, sending data out, decoding and running hidden payloads, registering background tasks, wiping files.
- **Things aimed at agents:** repositories that install hooks or MCP servers, redirect an agent's traffic, hide invisible text, or carry instructions like "ignore previous instructions".
- **Hostile archives:** path traversal, escaping links, duplicate members, archive bombs.
- **Very new releases** that also run code during installation.

Verdicts are `APPROVED`, `REVIEW_REQUIRED`, `BLOCKED` and `ANALYSIS_FAILED`. Only you can approve a refused item, and only for exactly those bytes:

```sh
landwaiter log
landwaiter report sha256:…
landwaiter approve sha256:… "read it, it is fine"
```

Known malware cannot be approved.

### When you are not sure

`landwaiter observe` runs a refused download, or any package file, in a throwaway container and tells you what it did. This is shortened output for a harmless test script:

```text
$ landwaiter observe suspicious.sh
SUSPICIOUS  suspicious.sh
  CRITICAL opened decoy credential files during run
           > ~/.ssh/id_ed25519
  HIGH     changed files that run at login or inside developer tools
           > ~/.bashrc
  MEDIUM   tried to use the network during run
           > collector.invalid
```

The home directory in there is fake and its credentials are decoys. The network is a stand-in that answers everything and records what is sent. It installs and loads npm packages, wheels and source distributions, and runs shell scripts. [How it works, and how malware can fool it](docs/observe.md). A quiet run never approves anything.

In a test on 200 real malware samples it exposed 44 of 100 from npm and 22 of 100 from PyPI, including 12 that the static rules had missed. It flagged none of 100 popular packages. It runs Linux, so malware written for Windows does nothing in it.

### When something turns out to be malware later

In managed mode the running gateway looks up, in OSV, each package this machine has already been given: shortly after start if the last complete recheck is more than 24 hours old, then every 24 hours. You can also run `landwaiter recheck` yourself. It reports any that are now known malware, with the date they were approved, the digest and the advisory. It knows what was downloaded, not where it is installed. Git repositories, URLs and ordinary files are not looked up. A lookup that fails is listed as not checked. A run in which some lookups failed is retried after an hour and is not treated as complete. The command exits with 1 if it finds malware and 2 if it could not check everything. Newly found malware is logged, and the next agent session is told. Set `recheck` to `false` in the policy to turn the automatic lookup off. Enforced mode does not run it.

## How well it works

Measured on 23 December 2026 with samples that were not used to write the rules. Method, limits and how to reproduce it: [bench/RESULTS.md](bench/RESULTS.md).

| | Result | 95% interval |
|---|---|---|
| Popular packages wrongly stopped | 0 of 397 | 0–1.0% |
| Known-malicious npm packages stopped **by the static rules alone** | 68 of 130 (52%) | 44–61% |
| Known-malicious PyPI packages stopped **by the static rules alone** | 83 of 112 (74%) | 65–81% |

The last two rows matter most, because they estimate how it does against malware nobody has reported yet. **More than a third of these samples (91 of 242) got past the static rules.** With the malware feed included, 96% and 94% were stopped, but that figure is flattering: the samples come from a public dataset that feeds such databases.

## What it does not do

- It does not watch behaviour unless you ask it to with `landwaiter observe`. Malware that hides well enough passes.
- It does not analyse compiled programs. A directly downloaded binary needs your review. Binaries inside packages are counted in the report, not inspected.
- It does not verify signatures or provenance, or detect typosquatting.
- In managed mode it does not see: web pages the agent reads with its own fetch tool, MCP servers' own traffic, git over SSH, Homebrew, Docker images, and Go programs on macOS (including `go get` and `gh`).
- It does not inspect a repository's older commits.
- It cannot solve prompt injection. It recognises some known phrasings and hidden characters.
- Only macOS and Linux are supported.

The [threat model](docs/threat-model.md) lists all of this against each threat.

## Privacy

Everything runs on your machine. The only thing sent out is the **name and version** of public packages, to osv.dev. In managed mode that lookup also runs daily for packages already given. File contents, paths and repository names are not sent. There is no telemetry and no account. To run without the lookup, see [configuration](docs/configuration.md).

The gateway reads HTTPS traffic from shell commands to known download hosts, using a certificate authority created on your machine. It is never added to your system or browser trust store. [Details and risks](docs/architecture.md#the-local-certificate-authority).

## Related work

Landwaiter would be redundant if these already did the job. Several do parts of it well, and you may want one of them instead: see [docs/prior-art.md](docs/prior-art.md).

## Contributing

Missed malware and false alarms are the most useful reports. See [CONTRIBUTING.md](CONTRIBUTING.md), the [roadmap](docs/roadmap.md) and, for vulnerabilities, [SECURITY.md](SECURITY.md).

Licensed under [Apache 2.0](LICENSE).
