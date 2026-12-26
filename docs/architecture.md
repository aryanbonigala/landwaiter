# Architecture

## The idea

An agent's downloads go through a local HTTPS proxy, the *gateway*. For each response that holds software, the gateway:

1. writes the body to a private quarantine file while hashing it;
2. opens it in memory and applies the rules (`internal/artifact`, `internal/analyze`);
3. looks the package up in OSV at the same time (`internal/intel`);
4. evaluates the policy (`internal/policy`);
5. records the evidence and decision (`internal/ledger`);
6. sends the bytes **from the file descriptor it opened in step 1**, or a refusal.

Metadata, such as registry JSON, passes through unchanged, so lockfiles keep their normal URLs.

## Why a proxy, and not command parsing

The first design was to parse the agent's command, scan the package it named, and let the command run. Three problems ruled it out:

- the package manager downloads again after the scan, so the bytes can differ;
- the parser sees `make setup`, not the forty installs inside it;
- every package manager needs its own parser for its own syntax.

A proxy sees every download by every tool that respects proxy settings. The cost is that it must decrypt HTTPS.

Commands are still parsed, in the hook, but only to refuse obvious attempts to go around the gateway. That parser is a guard rail and nothing depends on it for security.

## Git

A git fetch names the object IDs it wants. The gateway fetches those objects itself, without history, into a bare repository with hooks, credentials and user configuration disabled. It reads the files with `git cat-file` and never checks them out. Only if every requested commit is approved does the client's own fetch go ahead. Object IDs are content hashes that the client verifies, so what arrives is what was inspected.

A normal clone also brings history, which is not inspected. Managed mode allows this and notes it in the report. Enforced mode requires `--depth 1`.

## Decisions

`policy.Evaluate` is a short pure function. In order:

1. Known malware is `BLOCKED`. Nothing overrides this.
2. A user approval for this exact digest is `APPROVED`.
3. Any critical finding is `BLOCKED`.
4. Any required check that did not complete is `ANALYSIS_FAILED`.
5. Any high finding, an opaque program, or a very new release that runs code during installation is `REVIEW_REQUIRED`.
6. Otherwise `APPROVED`.

There is no score to average, so good marks elsewhere cannot offset a critical fact. A randomised test checks that adding bad evidence never improves a verdict.

There is no "restricted" verdict yet. It would have to change what the software is allowed to do, and today only enforced mode could honour that. Printing a label that nothing enforces would mislead people.

## What the agent is told

Package names, paths and file contents are chosen by whoever published them, and an agent reads whatever we print. So messages to agents contain only text written in this repository, digests, and names reduced to a small character set. Excerpts appear only in `landwaiter report`, escaped for the terminal.

## Who may approve

An approval must come from a person. Claude Code's `ask` decision looks like the right tool, but when we tested it (2.1.357) a session in `bypassPermissions` mode ran the command without asking. Codex documents that it ignores `ask`. So the hook uses `ask` only in Claude Code's `default` and `acceptEdits` modes and denies everywhere else. In managed mode this is a guard rail; in enforced mode the approval file is out of the agent's reach.

## The local certificate authority

The gateway creates a CA on first use in `~/.landwaiter/ca`, valid for one year. It is not added to the system or browser trust store. Only processes that receive the gateway's environment variables trust it.

The risk: anyone who can read `ca-key.pem` could impersonate websites to those processes. That requires already having access to your files. In enforced mode the agent's container has the certificate but not the key.

Requests to inspected hosts, including any credentials in their headers, pass through the gateway's memory. They are not logged. Stored URLs have their query strings removed.

npm package metadata is changed on the way. npm runs install scripts that the registry lists there, even if the package itself has none, so the gateway removes them. npm then uses the scripts in the package, which has been inspected.

Package registries from your own settings are inspected too. Before a command that downloads something, landwaiter looks for them in the settings of npm, Yarn, Bun, pip, uv and Poetry, in `requirements*.txt`, in environment variables and in the command itself. It keeps the host names in `~/.landwaiter/registries.json`, which can only add hosts to inspect. The names of packages from these registries are not sent to OSV or to public registries, so they get no check against known malware. Enforced mode ignores the list.

Hosts that are not known for downloads are tunnelled without decryption, except when the client is `curl`, `wget` or `git`. Go programs on macOS are always tunnelled, because they ignore the certificate setting.

A download can start at an inspected host and be redirected to one that is not known for downloads. For `GET` and `HEAD` the gateway follows such a redirect itself and inspects what comes back, judged by both the first and the last address. It does this for `curl` and `wget` too, so they see the final reply and not the redirect. While the way stays on the site that was asked, the gateway sends the client's headers and the site's cookies along. After that it sends only `User-Agent` and `Accept`, so a download that needs a login at a second site fails. `git` gets the redirect itself, because it has to know the new address. In enforced mode every step has to be allowed by the policy. Other redirects go back to the client with the address written out plainly, because programs disagree on how to read odd ones. An address that cannot be read clearly is refused.

If the address or the server gives a download the name of a package or of an archive such as `.tgz` or `.zip`, it has to be a zip or tar archive. Anything else under such a name is refused.

Many programs accept the body of an error reply as if it were the file. The gateway passes on an ordinary error message, but leaves out a body that it would otherwise have to inspect. Replies of a git server are passed on without inspection, because the objects a git client asks for were inspected before. They have to look like such a reply, come from the host that was asked, and not go to `curl` or `wget`.

## Trusted computing base

Go's standard library, one dependency (`mvdan.cc/sh`, a shell parser used only by the hook), and the system `git`. Rules and policy are plain Go and JSON. A YARA or Semgrep engine would add detection but also a large parser for hostile input, so it should run in its own sandbox if it is added.

## State

`~/.landwaiter` holds `policy.json`, `approvals.json`, `events.jsonl` (append-only log), `records/` (full evidence), `static/` (cached analysis, keyed by digest, identity and rule version), `quarantine/` (refused files, for inspection), `cache/`, `ca/`, and two small files that remember when past downloads were last rechecked and which alerts were shown. Separate package-manager caches prevent files fetched before landwaiter was installed from being reused unseen.

Verdicts are not cached. Each download is evaluated again with current policy and with intelligence no more than an hour old.
