# Threat model

## What we protect

Your credentials, files and machine from software that an AI agent acquires, and the integrity of the decision about that software.

## Who we defend against

1. **A malicious publisher** who controls a package, repository, script or archive, and knows how landwaiter works.
2. **A compromised server** that returns different content to different requests.
3. **Text aimed at the agent**, trying to make it install something or disable protection.
4. **In enforced mode only: the agent itself**, whether hijacked or mistaken.

## What we trust

Your operating system and account, the landwaiter binary, `git`, Docker and the kernel (enforced mode), TLS to the origin, and OSV's answers. A malicious process that already runs as you is out of scope.

## Requirements

Each has a test. "Managed" assumes the agent does not try to evade; see below.

| # | Requirement | Managed | Enforced | Evidence |
|---|---|---|---|---|
| R1 | Refused bytes are never delivered | yes | yes | `TestRefusedBytesAreNeverDelivered`, `TestGitClone` |
| R2 | Delivered bytes are the inspected bytes | yes | yes | `TestReleasesExactlyTheInspectedBytes`, `TestSubstitutionBetweenRequests` |
| R3 | An approval covers one digest only | yes | yes | `TestApprovalIsForOneDigest` |
| R4 | A failed check is not a pass | yes | yes | `TestIntelligenceOutageFailsClosed`, `TestIncompleteDownloadFailsClosed`, `TestUnnamedRegistryArchiveFailsClosed` |
| R5 | Inspection never executes the artifact or writes to a path it chose | yes | yes | By construction; `TestHostileStructure`, `FuzzOpen` |
| R6 | More bad evidence never improves a verdict | yes | yes | `TestMonotonic` |
| R7 | Artifact text cannot pose as landwaiter's words to the agent | yes | yes | `TestLabelsCannotCarryInstructions` |
| R8 | The agent cannot approve its own request | guard rail | yes | `TestAgentCannotApprove`, `test/enforced` |
| R9 | There is no network path except the gateway | **no** | yes | `test/enforced` |
| R10 | Host credentials are not visible to the agent, other than those in the workspace or its git history and those you pass with `--env` | **no** | yes | `test/enforced` |

These are tests, not proofs. They show the property held in the cases tried.

## How managed mode can be bypassed

An agent running as you can, for example, write a script that opens a socket directly, call `/usr/bin/curl` from a program that clears its environment, edit the plugin's files, or modify `~/.landwaiter` with an obfuscated command. The hook refuses the plain forms of these to stop mistakes and careless injected instructions. If you need to withstand an agent that is trying, use enforced mode.

## Coverage by threat

**Detects** means there are rules for it, not that they always succeed. See the measured rates in [bench/RESULTS.md](../bench/RESULTS.md).

| Threat | Status |
|---|---|
| Known malicious packages | Detects (npm, PyPI, crates.io, by name and version) |
| Unknown malware in install-time code | Detects some |
| Unknown malware in code that runs on first use | Detects some, fewer |
| Behaviour that only shows when code runs | `landwaiter observe`, on request, exposed 66 of 200 real samples. Strict mode (off by default) runs install-time code before delivery and stopped 19 of 126 samples that an earlier version of the static rules missed |
| Obfuscated or encoded payloads | Detects common forms |
| Persistence, destruction, credential access, exfiltration | Detects as capabilities of code. Enforced mode also limits the effect |
| Malicious dependencies, build dependencies, runtime downloads | Each is inspected as it is downloaded |
| Substituted artifacts, changing servers | Prevented (R2) |
| Install scripts that only the npm registry lists, not the package | Prevented for inspected registries, which include private ones from your settings |
| A script under an address without a file ending | Recognised by its first line (`#!`) or the type the server gives. A script that has neither looks like a page and is **not inspected**, unless it comes from a host such as raw.githubusercontent.com |
| Hostile archives | Detects traversal, links, duplicates, bombs, and archives that tools can read in different ways |
| Scripts that look like another kind of file | Detects them if they have the name of a script such as `install.sh`, start with `#!` or are named in the command of an npm install script. In a direct download, the readable lines of a file that a shell would run are inspected too, for files up to 4 MB. Another file that is not text is not inspected. [What is followed](architecture.md#what-is-followed) has limits |
| Agent hooks, MCP definitions, traffic redirection in repositories | Detects |
| Hidden text, known injection phrases | Detects; paraphrases pass |
| Orders to the agent in the descriptions of an MCP server's tools, in Python, JavaScript, Go, Rust, C#, Java, Kotlin or JSON: to use private keys, to read something and give away its content, to change what other tools get, or about a tool that the package does not have; also a part marked with `<IMPORTANT>` or similar with an order about secrets, a download to run or keeping something from the user, or a comment `<!-- -->` with one of the last two | Detects common forms and asks for a review; in files that are tests, examples or documents by their name or folder it only adds a note, unless an installation starts the file or a link points to it. Orders to give away a public key pass. Other wording and other languages than English pass, and so do orders in what a tool answers or in the names of its parameters, and so do descriptions that are put together while the server runs, sent by it, or given to a function first, and orders about a tool whose name is also somewhere else in the package |
| Prompt injection against the auditor | Not applicable: no model takes part in decisions |
| Fabricated user approval | Text claiming approval is flagged and has no effect |
| Known vulnerabilities | Reported. Set `review_vulnerable` to stop them |
| Resource exhaustion by an archive | Limited by budgets; running out is a failed check |
| Resource abuse by installed software | Enforced mode sets memory and process limits only |
| Typosquatting, dependency confusion, maintainer changes | **Not covered**, except that very new releases with install code need review |
| Signatures, provenance, source and binary mismatch | **Not covered** |
| Compiled code, model weights, pickles, notebooks | **Not covered.** A direct download of a compiled program needs review |
| Container images, Homebrew, system packages | **Not covered** in managed mode. Unreachable in enforced mode by default |
| Web pages read by the agent's own tools, MCP traffic | **Not covered** |
| A harmful release of landwaiter itself | The gateway installs a release only after it has been public and unchanged for a week. **A takeover of the project that nobody notices in that time is not stopped.** `update_after_days: 0` turns updates off |
| Newly reported malware that is already installed | In managed mode the gateway rechecks past downloads daily and the next session is told. `landwaiter recheck` can also be run by hand. Enforced mode does not recheck automatically |

## Observing hostile code

`landwaiter observe` is the one place where landwaiter runs an artifact on purpose, so it is the riskiest. The artifact runs as an unprivileged user in a container without host files, credentials or a real network. A kernel vulnerability could still let it out. The analysis described in R5 never runs anything.

## Residual risks in enforced mode

- A container shares the host's kernel. Use `--runtime=runsc` (gVisor) for a stronger boundary; we have not tested it.
- The workspace is writable, and the agent may leave code there that you later run on the host. Git's `hooks` and `config` are read-only for this reason, but the agent can write to `.git/CONFIG` in capitals on a Mac, replace the whole `.git` folder or lead git elsewhere with a file `.git/commondir`. With `--branch` the agent never gets your repository, and its work comes back as commits; see [enforced.md](enforced.md). Git on the host then reads data that the agent made. Its size, the time and the memory for each object are limited, the memory in total is not. Other files are not protected.
- landwaiter refuses a workspace that is a link, but follows one further up in the path, also if it is put there during the start. Do not start it in a folder inside of another agent's workspace.
- A request to an allowed host can carry data in its URL. Only hosts in the policy are reachable, and only for downloads.
- Hosts you add to `egress_allow`, such as a model provider, are not inspected.
- Software approved by mistake runs with everything the agent has inside the container.
