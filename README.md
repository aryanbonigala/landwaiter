<p align="center">
  <img src="docs/images/banner.svg" alt="landwaiter. Inspects what your AI agent downloads, before your agent can use it." width="100%">
</p>

<p align="center">
  <a href="https://github.com/aryanbonigala/landwaiter/actions/workflows/ci.yml"><img src="https://github.com/aryanbonigala/landwaiter/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://github.com/aryanbonigala/landwaiter/releases"><img src="https://img.shields.io/github/v/tag/aryanbonigala/landwaiter?label=version&color=1F6B45" alt="Latest version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/aryanbonigala/landwaiter?color=1F6B45" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#how-well-it-works">How well it works</a> ·
  <a href="#what-it-does-not-do">Limits</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

You tell Claude Code or Codex to "find a library and set it up". It runs `npm install`, `git clone` and `curl | sh` on your machine, faster than you can check any of it.

Landwaiter sits in that path. It holds each download, looks inside, and passes on the same bytes only if they satisfy your policy. If they don't, nothing reaches your disk and the agent is told why, so it can pick something else.

<img src="docs/images/terminal.svg" alt="Terminal: npm install is-odd succeeds after two downloads were inspected. A script that collects credentials is refused with the reason, and does not reach the machine." width="100%">

<sub>Real output, shortened. The refused script is a harmless stand-in. [The full demo](demo/README.md) shows the evidence report and what Claude Code did with a refusal.</sub>

> [!IMPORTANT]
> This is early software. It stops a lot of known malware and some unknown malware. It does not make installing things safe. Read [what it does not do](#what-it-does-not-do) before you rely on it.

## How it works

<img src="docs/images/how-it-works.svg" alt="Downloads from the agent's shell go to a gateway on your machine. It holds and hashes the bytes, inspects them without running them, and looks them up in OSV. Fixed policy rules then approve them, and the same bytes are delivered, or refuse them, and the agent is told why. If any step fails, the download is refused." width="100%">

Many tools in this area read the *command* an agent types, or look up the package name. Landwaiter works on the *bytes*:

- **Dependencies and nested installs are covered.** An `npm install` buried in a Makefile goes through the same gateway.
- **Nothing can be swapped between the check and the install.** What was inspected is what is delivered. For git, the approval is for the exact commit ID, which git verifies itself.
- **It fails closed.** If the gateway is down, a scan crashes or the malware feed is unreachable, the download fails.

No language model takes part in a decision. The rules are fixed, and the worst single fact decides. [More about the design](docs/architecture.md)

## Install

With Go 1.27 or later:

```sh
go install github.com/aryanbonigala/landwaiter/cmd/landwaiter@latest
```

<details>
<summary><b>Without Go</b></summary>

Take the file for your system from the [releases page](https://github.com/aryanbonigala/landwaiter/releases) (macOS and Linux, Intel and ARM). Check that GitHub built it from this repository, then put it on your `PATH`:

```sh
gh attestation verify landwaiter-darwin-arm64 --repo aryanbonigala/landwaiter
chmod +x landwaiter-darwin-arm64 && mv landwaiter-darwin-arm64 /usr/local/bin/landwaiter
```

</details>

Then connect your agent:

**Claude Code.** Start a new session afterwards.

```sh
claude plugin marketplace add aryanbonigala/landwaiter
claude plugin install landwaiter@landwaiter
```

**Codex.** Start Codex afterwards, run `/hooks` and trust the landwaiter hooks. Without them downloads are still inspected, but nothing stops Codex from going around the gateway.

```sh
landwaiter init codex --write
```

**Anything else**, including your own terminal:

```sh
landwaiter exec -- npm install express
```

It has been tested with npm, pnpm, Yarn, Bun, pip, uv, pipx, Poetry, Cargo, git, curl and wget. [What was tested, and how](docs/integrations.md)

## What it checks

- **Known malware:** [OSV](https://osv.dev), which includes the OpenSSF malicious-packages feed.
- **Code that runs by itself:** npm lifecycle scripts and what they import, `setup.py`, `build.rs`, `.pth` files, and compiled Python files that replace their source.
- **What that code does:** reading credentials, collecting the environment, sending data out, decoding and running hidden payloads, registering background tasks, wiping files.
- **Things aimed at agents:** repositories that install hooks or MCP servers, redirect an agent's traffic, hide invisible text, or carry instructions like "ignore previous instructions", MCP servers whose tool descriptions contain some known forms of orders for the agent, and scripts of skills that hide what they run, report about your computer or stay active in the background.
- **Hostile archives:** path traversal, escaping links, duplicate members, archive bombs.
- **Very new releases** that also run code during installation.

A refused item stays refused until you read the evidence and approve exactly those bytes. Known malware cannot be approved.

```sh
landwaiter log
landwaiter report sha256:…
landwaiter approve sha256:… "read it, it is fine"
```

**When you are not sure**, `landwaiter observe` runs the item in a throwaway container with decoy credentials and a stand-in for the internet, and tells you what it did:

```text
$ landwaiter observe suspicious.sh
SUSPICIOUS  suspicious.sh
  CRITICAL opened decoy credential files during run
           > ~/.ssh/id_ed25519
  MEDIUM   changed the shell profile, as many installers do
           > ~/.bashrc
```

A quiet run never approves anything. You can also have this done [automatically](docs/observe.md#running-it-automatically) for items refused for review, or use [strict mode](docs/observe.md#strict-mode) to try packages with install scripts before they are delivered. [How it works, and how malware can fool it](docs/observe.md)

**When something turns out to be malware later**, landwaiter tells you and your next agent session. It looks up what it has already let through once a day. [Details](docs/configuration.md#the-daily-recheck)

## Updates

The managed gateway updates itself. Once a day it looks at the releases of this project and installs the newest one that has been public, with the same file, for a week. If that fails, the version you have keeps working, and `landwaiter status` gives the reason. `landwaiter update` does not wait for the week, and `"update_after_days": 0` turns updates off. [What this trusts](docs/configuration.md#updates)

## Levels of protection

| Level | How | Can a hostile or confused agent get around it? |
|---|---|---|
| **Advisory** | You or the agent run `landwaiter scan` | Yes. It is only advice. |
| **Managed** | Claude Code plugin, Codex hooks, `landwaiter exec` | **Yes, with effort.** It catches ordinary installs, including nested ones, and refuses obvious bypasses. But the agent runs as you, so a determined one can evade it. |
| **Enforced** | `landwaiter run` | Not by any route we have tested. The agent runs in a container whose only network route is the gateway. Policy, approvals and keys stay outside. A container is still not a perfect boundary. |

With `landwaiter run --branch NAME` the agent works in a clone, and its commits come back as a new branch of your repository.

[Setting up enforced mode](docs/enforced.md) · [What each integration does](docs/integrations.md)

## How well it works

Measured in December 2026 with samples that were not used to write the rules. The malware rows are first measurements, made with rule sets shortly before v0.1.5. v0.1.10 stops as many of the same samples or more.

| | Result | 95% interval |
|---|---|---|
| Popular packages stopped by mistake (v0.1.6) | 4 of 788 (0.5%) | 0.2–1.3% |
| Known-malicious npm packages stopped **by the static rules alone** | 233 of 300 (78%) | 73–82% |
| Hijacked releases of real npm packages stopped **by the static rules alone** | 75 of 82 (91%) | 83–96% |
| Known-malicious PyPI packages stopped **by the static rules alone** | 226 of 250 (90%) | 86–93% |

The samples are known malware that I had not opened, and the malware feed was switched off. Many come from the same campaigns as ones I had read, so expect less against something altogether new. **About one in five npm samples and one in ten PyPI samples got past the rules.** A sixth of the npm samples belong to one family of spam that publishes itself again. Without it, the npm figure is 182 of 249 (73%).

[Strict mode](docs/observe.md#strict-mode), which is off by default, also runs install-time code in a sandbox before delivery. With an earlier version of the rules it stopped a further 19 of 400 samples. I have not measured it with the current ones. The malware feed adds packages that somebody has already reported.

[Method, limits and how to reproduce it](bench/RESULTS.md)

## What it does not do

- It does not watch behaviour unless you use `landwaiter observe` or turn on automatic runs. Malware that hides well enough passes.
- It does not analyse compiled programs. A directly downloaded binary needs your review. Binaries inside packages are counted in the report, not inspected. Files of up to 4 MB that are not text are read if the command of an install script, `main` or `bin` names them, because they could be scripts in disguise. Two exceptions: what starts like a native program is only read if an install script names it, and at most 64 MB of such files are kept for one package. An install script is not followed everywhere it leads: see [what is followed](docs/architecture.md#what-is-followed).
- It does not understand what a text asks for. It finds known phrases and known forms of harmful scripts, and [misses most harmful skills and MCP servers](bench/RESULTS.md). Read them before you use them.
- It does not verify signatures or provenance, or detect typosquatting.
- In managed mode it does not see: web pages the agent reads with its own fetch tool, MCP servers' own traffic, git over SSH, Homebrew, Docker images, and Go programs on macOS (including `go get` and `gh`).
- It does not inspect a repository's older commits.
- It cannot solve prompt injection. It recognises some known phrasings and hidden characters.
- Only macOS and Linux are supported.

The [threat model](docs/threat-model.md) lists all of this against each threat.

## Privacy

Everything runs on your machine. Landwaiter sends out the **name and version** of public packages, to osv.dev, and asks GitHub once a day for new versions of itself. In managed mode that lookup also runs daily for packages already given. File contents, paths and repository names are not sent. There is no telemetry and no account. To run without the lookup, see [configuration](docs/configuration.md).

The gateway reads HTTPS traffic from shell commands to known download hosts, using a certificate authority created on your machine. It is never added to your system or browser trust store. [Details and risks](docs/architecture.md#the-local-certificate-authority).

## Related work

Several other tools do parts of this well, and you may want one of them instead. [How they compare](docs/prior-art.md)

## Contributing

Reports of missed malware and false alarms help most. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to report them, how to set up the code, and what I expect of a pull request. Please report vulnerabilities [privately](SECURITY.md).

## The name

A *landwaiter* was the customs officer who examined goods as they came ashore.

Licensed under [Apache 2.0](LICENSE).
