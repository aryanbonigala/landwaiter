# Observe

`landwaiter observe DIGEST|FILE` runs one artifact and reports what it did. Use it when landwaiter asks for a review and reading the code does not settle it.

It needs Docker and the gateway image from [enforced mode](enforced.md). The first run builds an image of about 730 MB from Alpine packages, with a compiler, because many packages build native code.

## What happens

1. **Dependencies** are fetched through the gateway, in enforced mode, without running any code from them. For a Python source distribution they come from the lists it declares, because asking it properly would already run its code. If something cannot be fetched or is refused, the artifact is run without it. Artifacts from a private registry are always run alone, so that no public registry learns the names of your packages.
2. **The artifact runs** in a second container that has no way out. It is installed and then loaded: `npm rebuild` and `require`, or `pip install` and `import`, or `setup.py install` if pip refuses the package. Scripts are just run.
3. **It is watched** with `strace`, from a user the artifact cannot reach. Its home directory holds decoys: SSH and cloud keys, tokens for npm, GitHub, Docker and Claude, a wallet. Its environment holds decoy tokens.
4. **The internet is a stand-in.** Every name resolves and every address answers on common ports, inside the container. HTTPS works because the image trusts its own certificate authority. Everything sent is recorded and searched for the decoys and the machine's name, also when it is compressed or encoded in base64 or hex.

## What it reports

| Finding | Severity |
|---|---|
| Opened a decoy credential | critical |
| Read a decoy but hid it from the trace, for example by moving it first | critical |
| Sent a decoy credential over the network | critical |
| Deleted or changed files in the home directory | critical |
| Sent the machine's name over the network | high |
| Contacted a service that hands out addresses for collecting data, such as webhook.site | high |
| Connected to an address written into the program, instead of a named server | high |
| Asked a public service for the machine's address or location | high |
| Changed shell profiles, or the configuration of Claude, Codex, Cursor or VS Code | high. For a script that is run directly, a changed shell profile is medium, because many installers do that |
| Did more than could be recorded | high |
| Used the network in any other way, with the names it looked up | medium, because many honest packages download something |

Exit codes: `0` it ran to its end and nothing suspicious was seen, `3` something was, `1` no conclusion. A step that fails or hits its time limit gives no conclusion, because stalling is an easy way to outlast an observer. `--json` prints everything.

## How it can be fooled

A quiet run is weak evidence, which is why it never approves anything. Software can:

- be written for Windows or macOS, or need a tool the sandbox lacks. This is probably the most common reason for a quiet run on real malware;
- notice the container, the tracer or the odd replies from the network, and behave;
- wait for a date, a real payload from its server, or a function call that loading does not make;
- encrypt what it sends. The contact is still reported, but only as network use.

Three checks guard the recording itself. Before each run the sandbox reads a file and must find that read in the trace, and sends a decoy and must find it in the network record. And decoys belong to another user, so the artifact cannot reset their access times.

## Running it automatically

Set `"observe": true` in `~/.landwaiter/policy.json` and restart the gateway. From then on, every download that is refused with `REVIEW_REQUIRED` is also run in the sandbox:

1. The download is refused at once, as usual. Nothing waits for the sandbox.
2. The item runs in the background. One runs at a time, and up to 16 can wait.
3. The agent that asked for it is told the result with its next command. You see it in `landwaiter log` and `landwaiter report`.

This helps you decide about a refused item. It does not find more malware, because items that the static rules approve are not run. Expect "no conclusion" for many install scripts: they stop when they are not root or do not recognise the system.

No result lifts the refusal. Only you can approve the item.

It is off by default because it runs code that landwaiter already finds doubtful, on your machine, without asking each time. A container is a strong barrier but not a perfect one. Items that are `BLOCKED` are never run automatically. Git repositories, compiled programs and archives from outside npm and PyPI are not run.

It needs Docker and the gateway image, as above. Rebuild the image when you update landwaiter. If a run fails, the result is "no conclusion" and the cause is in `~/.landwaiter/gateway.log`.

## Strict mode

Set `"observe_installs": true` and restart the gateway. Now a download that passed every other check, but runs code during installation, is run in the sandbox **before** it is delivered. That covers:

- npm packages with an install script or a `binding.gyp`,
- Python source distributions with a `setup.py`, and wheels that run code at every Python start,
- scripts that are downloaded directly, such as `curl ... | sh` installers.

What happens next:

- If it did something critical in the sandbox, such as reading the decoy keys, it is `BLOCKED`. If it did something of high severity, it needs review.
- If the sandbox itself does not work, for example because Docker is not running, the download is refused with `ANALYSIS_FAILED`.
- If the run gives no conclusion and nothing suspicious was seen, it **is delivered**. This happens when the item fails to install, load or finish in time. Many honest items do, because they need a compiler, another system or the real internet. Malware can do so on purpose.

The install waits. In the benchmark half of the trials took 19 seconds or less, a quarter took more than 30, and the longest took 156. A busy machine is slower. The result is kept, so the next install does not wait. Two run at a time, so several at once take longer. In this mode landwaiter raises the time limits of pip, uv, npm, pnpm, Yarn and Poetry to five minutes, unless you have set your own. If one gives up anyway, the trial goes on, and trying again picks up its result.

This is the setting that can stop malware the static rules miss. On 400 real samples it raised the share that was stopped from 58.5% to 64.0% for npm and from 78.5% to 82.5% for PyPI. The rest was still delivered. That was with an earlier version of the static rules, which now stop more by themselves.

False alarms, from small samples: I ran 44 popular packages that execute code during installation with `observe`. None was flagged and 7 gave no conclusion. I also downloaded ten well-known install scripts in strict mode. nvm's was stopped because it edits the shell profile, so for scripts that is now reported but does not stop them. None of the other nine ran to the end, so strict mode says little about installers.

It does nothing about packages that act only when they are used, and it runs more unknown code on your machine, in a container.

## What has been tested

- `test/observe/run.py` runs 41 harmless fixtures, in CI on Linux and by hand on macOS. They read decoys directly, through links, after moving them and from detached processes; send them by HTTPS, DNS and raw sockets; plant hooks; delete files; attack the tracer; forge output; flood the log; and stall.
- 200 real malware samples, with an earlier sandbox: 66 exposed.
- 400 real malware samples in strict mode: 19 stopped of the 57 it tried.
- 100 popular packages: none flagged, 7 without a conclusion, 3 not runnable.

Details and limits: [bench/RESULTS.md](../bench/RESULTS.md#running-real-malware-with-observe).
