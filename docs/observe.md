# Observe

`landwaiter observe DIGEST|FILE` runs one artifact and reports what it did. Use it when landwaiter asks for a review and reading the code does not settle it.

It needs Docker and the gateway image from [enforced mode](enforced.md). The first run builds a small image from Alpine packages.

## What happens

1. **Dependencies** are fetched through the gateway, in enforced mode, with install scripts turned off. If one is refused, the run stops there. Source distributions and scripts skip this step, because reading a source distribution's requirements would already run its code.
2. **The artifact runs** in a second container that has no network at all. It is installed and then loaded: `npm rebuild` and `require`, or `pip install` and `import`. Scripts are just run.
3. **It is watched** with `strace`, from a user the artifact cannot reach. Its home directory holds decoys: SSH and cloud keys, tokens for npm, GitHub, Docker and Claude, a wallet.

## What it reports

| Finding | Severity |
|---|---|
| Opened a decoy credential | critical |
| Read a decoy but hid it from the trace, for example by moving it first | critical |
| Deleted or changed files in the home directory | critical |
| Changed shell profiles, or the configuration of Claude, Codex, Cursor or VS Code | high |
| Did more than could be recorded | high |
| Tried to use the network, with the names it looked up | medium, because many honest packages download something |

Exit codes: `0` it ran to its end and nothing suspicious was seen, `3` something was, `1` no conclusion. A step that fails or hits its time limit gives no conclusion, because stalling is an easy way to outlast an observer. `--json` prints everything.

## How it can be fooled

A quiet run is weak evidence, which is why it never approves anything. Software can:

- notice the container, the tracer, the missing network or the odd home directory, and behave;
- wait for a date, a server's answer, or a function call that loading does not make;
- read the environment. The decoys there are visible to the artifact, but reading them leaves no trace here.

Two checks guard the recording itself. Before each run the sandbox reads a file and must find that read in the trace. And decoys belong to another user, so the artifact cannot reset their access times.

## What has been tested

On 23 and 24 December 2026, on macOS with Docker Desktop:

- `test/observe/run.py` runs 25 harmless fixtures. They read decoys directly, through links, after moving them and from detached processes; plant hooks; delete files; attack the tracer; forge output; flood the log; and stall. It also runs in CI on Linux.
- 31 ordinary packages: 18 from npm, including ones that build or fetch native code, and 13 from PyPI. None was reported as suspicious. Two gave no conclusion: `bufferutil`, which wanted to download headers from nodejs.org, and `nx`, which does not load by itself. This is a small, hand-picked list and not an estimate.

It has **not** been tried on real malware, so there is no detection rate.
