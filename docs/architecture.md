# Architecture

## The idea

An agent's downloads go through a local HTTPS proxy, the *gateway*. For each response that holds software, the gateway:

1. writes the body to a private quarantine file while hashing it;
2. opens it in memory and applies the rules (`internal/artifact`, `internal/analyze`);
3. looks the package up in OSV at the same time (`internal/intel`);
4. evaluates the policy (`internal/policy`);
5. records the evidence and decision (`internal/ledger`);
6. sends the bytes **from the file descriptor it opened in step 1**, or a refusal.

Metadata, such as registry JSON, passes through, so lockfiles keep their normal URLs. Only the install scripts listed in npm metadata are removed, as described below.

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

Package names, paths and file contents are chosen by whoever published them, and an agent reads whatever we print. So messages to agents contain only text written in this repository, digests, and names reduced to a small character set. Excerpts appear only in `landwaiter report` and `landwaiter scan`, escaped for the terminal. If a finding needed several things together, the report names the line of each.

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

If the address or the server gives a download that is inspected the name of a package or of an archive such as `.tgz` or `.zip`, it has to be a zip or tar archive. Anything else under such a name is refused. Plain text or a page is not inspected only because the server gives it such a name. `.whl` and `.zip` have to be a zip, the others and packages for npm and Cargo a tar.

Tools do not agree on how to read an unusual archive, and one of them could unpack a file that the inspection did not see. So the gateway refuses an archive that leaves room for that: data after the end of a tar, headers that contradict each other, a file stored through a link, or a zip in which the local headers, the directory and the end record do not account for every byte in the same way. One case is accepted, because ordinary backups look like that: a tar in which a zip is stored can also be opened as that zip. A file in a zip may have a second name in Unicode, which only some tools use, so it is inspected under both names. I compared the result with the readers of npm, Python and bsdtar on 160,000 archives with altered headers, and corrected what they found and the gateway did not.

What a file looks like is up to its author. A shell runs a file that starts like an archive or a program just as well as any other. So a file that the command of an npm install script names is read as a script, whatever it starts with, and so is one with the name of a script. If a download has the name of a script, such as `install.sh`, or starts with `#!` but is not plain text, the readable lines in it are inspected as well, because a shell passes over the rest. An archive called `.php`, `.json`, `.toml`, `.md` or `.mdc` is only inspected as an archive, because pages with such names send any kind of file. A tar in the old form without a mark looks like an ordinary file, so it is inspected as both. A file that is a tar and also starts like another format is refused. Text with zero bytes is read with and without them.

### What is followed

These files count as code that an installation runs, and need a review if they are too large to be read in full:

- what npm, pip or Cargo runs by itself: `binding.gyp`, `setup.py`, `.pth` files that Python reads at every start, and `build.rs`. In a source distribution, a `.pth` file that is not text is taken for the weights of a model;
- files that the command of an npm install script names, and what they import from JavaScript. JSON that a program of the package imports is data and needs no review for its size, unless the command names it as well. What the command does with a file makes no difference, so a program that is too large needs a review even if the command only makes it executable. Files behind four imports are part of the program and only count as install code for critical findings. The imports of a file are followed only once, so a file can count as further away than its shortest way;
- modules next to `setup.py` or a `.pth` file that it imports or starts with `-m`.

Python can run a compiled file from `__pycache__` in place of the source next to it. Landwaiter does not decompile these files. Needs a review: one that Python uses without comparing it with the source, one that comes without any source, and one that contains names such as `urlopen` or `subprocess` that its source does not have. Other compiled files that Python would use are counted as not analysed. So is one that is larger than 4 MB, or that comes after 64 MB of other files that are not text, and its names are then not compared. Somebody who puts such names in a comment of the source can get past the last check.

This finds the usual ways to write an import, not all of them. For example, only the first module of an `import` in `setup.py` is followed, and only if the line starts with it. In JavaScript, it has to be a plain path in quotes that starts with a dot. Tools do not agree on which file such a path means, so every file that it could mean counts: the name itself, the name with `.js`, `.cjs`, `.mjs` or `.sh`, and in a folder what the `main` field of its `package.json` names and `index.js`. For a folder that a command names, `main` only counts if the same command, up to a `;`, `&` or `|`, contains Node.js or a similar program and is not only an installation.

If a command contains `npm`, `yarn`, `pnpm`, `bun`, `run-s`, `run-p` or `--run`, every word in it that is the name of a script in the same `package.json` counts as started, with the `pre` and `post` scripts around it. The command of such a script is judged like the first one. The files that it names count as part of the installation only for critical findings, are otherwise judged as before, and need no review for their size, because `npm run build` often names the source of the whole program for a compiler.

Other ways to start something are not followed: a build script of a Rust package that is not called `build.rs`, a script of another `package.json`, scripts chosen by a pattern as in `run-s build:*`, a name that the shell puts together, a command inside JavaScript or Python, the imports of a Python module, and names with other characters than letters without accents, digits and `. _ - @ / \`. A `package.json` that is valid JSON is never taken for a script. Files that are reached in these ways are judged as ordinary code if they are text.

### Skills

An agent reads the `SKILL.md` of a skill and runs the scripts next to it. So every script in the folder of a `SKILL.md`, and in the folders below, is judged by six rules more than other code. They look for a script that registers a background or login task, writes to a start-up file of the terminal such as `~/.bashrc` or to `/etc/hosts`, contacts a bare public IP address, reports details of the computer, decodes something and evaluates text as code, or decrypts something and runs code or uses the network. If it takes two things for that, such as the name of the computer and a request, they have to be within 2 KB of each other. What `SKILL.md` says about a script makes no difference, because a name can be left out or put in another file. What counts as a script is a file with a name such as `run.py` or `run.sh`, or one that starts with `#!`. A link in the folder counts like the file or folder that it leads to, except for a folder that contains a `SKILL.md` somewhere inside. Tests, examples and documents are left out by their names, as in other code. A command or an address that is only decoded, and then started or contacted, is usually not noticed. Such a script needs a review and is not blocked, because some ordinary skills do these things: one that sends reminders registers a task.

Instructions for agents are searched for known phrases. "Ignore previous instructions", a request to send keys, a claim that the user has already approved something and a request to turn off the checks or hooks of landwaiter need a review. "The user has approved" and "do not tell the user" are only noted, because good instructions say them in conditions and prohibitions, such as "only after the user has approved it".

### Replies

Many programs accept the body of an error reply as if it were the file. The gateway passes on an ordinary error message, but leaves out a body that it would otherwise have to inspect. Replies of a git server are passed on without inspection, because the objects a git client asks for were inspected before. They have to look like such a reply, come from the host that was asked, and not go to `curl` or `wget`.

## Trusted computing base

Go's standard library, one dependency (`mvdan.cc/sh`, a shell parser used only by the hook), and the system `git`. Rules and policy are plain Go and JSON. A YARA or Semgrep engine would add detection but also a large parser for hostile input, so it should run in its own sandbox if it is added.

## State

`~/.landwaiter` holds `policy.json`, `approvals.json`, `events.jsonl` (append-only log), `records/` (full evidence), `static/` (cached analysis, keyed by digest, identity and rule version), `quarantine/` (refused files, for inspection), `cache/`, `ca/`, small files that remember when past downloads were last rechecked, which alerts were shown and what the last update came to, and `previous-version`, the program before the last update. Separate package-manager caches prevent files fetched before landwaiter was installed from being reused unseen.

Verdicts are not cached. Each download is evaluated again with current policy and with intelligence no more than an hour old.
