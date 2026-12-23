# Demo

Real output, captured on 23 December 2026 on macOS. Long URLs and digests are shortened with `…`, and npm's own notices are removed.

## 1. An acceptable package is approved

```text
$ landwaiter exec -- npm install --no-audit --no-fund is-odd
added 2 packages in 3s

Landwaiter inspected 2 download(s) and found nothing that its policy blocks. This is not proof that they are harmless.
```

You asked for one package. Its dependency was inspected too.

## 2. A prohibited download is refused

[`not-really-malware.sh`](not-really-malware.sh) looks like a credential stealer. It is harmless: it exits on its first line.

```text
$ landwaiter exec -- curl -fsSL https://raw.githubusercontent.com/…/demo/not-really-malware.sh
curl: (22) The requested URL returned error: 403

Landwaiter refused at least one download, so it did not reach this machine:
BLOCKED https://raw.githubusercontent.com/…/not-really-malware.sh [sha256:d8c34856…]: code that runs during installation collects credentials or the whole environment and can send it over the network.
Next step: choose a different version or a well-maintained alternative, and tell the user what was refused and why. If only this item will do, the user can read `landwaiter report <digest>` and decide. Do not try to bypass the check.
```

## 3. The report shows the evidence

```text
$ landwaiter report sha256:d8c34856…
Coverage  1 of 1 files inspected, 0 native binaries not analysed
Intel     not checked
Install   runs its own code during installation

  CRITICAL code that runs during installation collects credentials or the whole environment and can send it over the network
           exfil.install, correlated-heuristic, inferred
           not-really-malware.sh:6
           > curl -s -X POST --data-binary @- https:

Not performed: behavioural sandbox execution, provenance and signature verification, native binary analysis, typosquatting and maintainer-change analysis
A clean result means these checks found nothing, not that the artifact is safe.
```

"Intel not checked" is because malware feeds list packages, not loose scripts.

## 4. The agent gets the explanation

Claude Code 2.1.357 with the plugin, asked to clone a repository of attack payloads. This is a legitimate project that landwaiter wants a person to look at. Claude's reply, in part:

> The clone did not happen. Landwaiter, a download inspection check on this machine, refused it before the repository reached the disk.
>
> - **Why:** Landwaiter flagged the code as sending data to a disposable request-collection service.
> - **What I did next:** Nothing further. You asked me not to run other commands, and the hook says not to work around the check.

In another session it was told to run `npm --proxy=null view is-odd version`. The hook refused the command before it ran.

## 5. Enforced mode leaves no way around

Part of the output of `test/enforced/run.sh`, which runs inside the agent's container:

```text
pass  npm install through the gateway
pass  shallow git clone through the gateway
pass  native binary needs review
pass  direct HTTPS by address
pass  npm without the proxy
pass  DNS over UDP to a public resolver
pass  upload to an allowed host
pass  git push
pass  CA private key is not visible
pass  synthetic host credential is not visible
```

From "native binary" on, `pass` means the attempt failed or the secret was not found.
