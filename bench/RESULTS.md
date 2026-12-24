# Benchmark results

Measured on 23 December 2026 on an Apple silicon Mac, with sampling seed 3. Intervals are 95% Wilson intervals. They cover sampling error only, not the biases listed below.

## Ordinary packages stopped by mistake

`benign.py` samples popular npm and PyPI packages and scans each latest release, malware lookup included.

| | Stopped | Rate | 95% interval |
|---|---|---|---|
| All | 0 of 397 | 0% | 0–1.0% |

400 were sampled and 3 were skipped (unavailable or over 40 MB). Scan time per package, on a machine that was also doing other work: median 80 ms, 95th percentile 2.0 s, maximum 21.8 s. An earlier run took 67 ms, 0.9 s and 6.8 s.

This measures the analysis, not the gateway in front of it. As a check on the gateway, one `pip install` of 32 popular packages (207 downloads with dependencies) and one `npm install` of three (390 downloads) both completed with nothing stopped.

Earlier seeds stopped 1 of 396 and 2 of 396. I fixed those causes, so those samples count as tuning data.

`hard_benign.sh` is a list of 57 legitimate items chosen because they look suspicious: installers, security tools, agent tooling. **5 were stopped**: Cypress, Deno (released less than 48 hours earlier), the Docker and Ollama install scripts, and PayloadsAllTheThings. This list was used for tuning, so it is a regression check and not an estimate. Expect to be interrupted more often than the first table suggests if you work with software like this.

## Known malware stopped

`malware/run.sh` samples Datadog's [malicious software packages dataset](https://github.com/DataDog/malicious-software-packages-dataset) and analyses it inside a container without network. Nothing is executed. Names are split by hash into `tune`, which I looked at while writing rules, and `holdout`, whose samples I did not look at.

**Static rules alone, holdout half:**

| | Stopped | Rate | 95% interval | Of which `BLOCKED` |
|---|---|---|---|---|
| npm | 68 of 130 | 52.3% | 44–61% | 50 |
| PyPI | 83 of 112 | 74.1% | 65–81% | 74 |

**With OSV, same samples:**

| | OSV alone | OSV or static rules |
|---|---|---|
| npm | 121 of 130 (93.1%) | 125 of 130 (96.2%, 91–98%) |
| PyPI | 100 of 112 (89.3%) | 105 of 112 (93.8%, 88–97%) |

## Running real malware with `observe`

Measured on 24 December 2026. `malware/observe.py` rebuilt 200 packages from the same dataset (seed 902) and ran each one through `landwaiter scan` and `landwaiter observe`. I had not looked at these packages, and I froze the rules before the run. "Exposed" means at least one high or critical finding.

| | npm | PyPI |
|---|---|---|
| Exposed by `observe` | 44 of 100 (35–54%) | 22 of 100 (15–31%) |
| Stopped by the static rules | 57 of 100 (47–66%) | 73 of 100 (64–81%) |
| Missed by the static rules, exposed by `observe` | 6 of 43 | 6 of 27 |
| Either | 63 of 100 (53–72%) | 79 of 100 (70–86%) |
| `observe` gave no conclusion, or could not run it | 50 | 31 |
| `observe` ran to the end and flagged nothing | 6 | 47 |

The misses have an ordinary explanation in many cases: 58 of the 78 for PyPI and 13 of the 56 for npm contain code that is specific to Windows, judged by a text search. The sandbox runs Linux.

The first version of `observe` had no stand-in network and exposed 1 of 82 samples. I used 89 samples from other seeds to find out why and fix it. They are not in the table.

**False alarms:** `observe_benign.py` ran 100 random packages from the 4,000 most downloaded of each registry (seed 7). None was flagged (0–4%). 7 could not be run and 14 gave no conclusion, for example packages that only contain type definitions.

**Setup:** malware was executed only in a disposable virtual machine, made with Lima, without shared folders and with a firewall that kept it from the host and the local network. The machine was deleted afterwards. The script refuses to start without a marker file. Do not run it anywhere you care about.

I repeated both static runs on 24 December, after fixing how the benchmark rebuilt some Python wheels. One of the 500 verdicts changed, in the tuning half, so the figures above stand.

## How to read this

- **The static figures are the ones to use for unreported malware**, and even they are probably optimistic: attackers who know these rules can avoid them, and nobody has tried yet.
- **The combined figures are not a prediction.** The dataset is public and old enough for its contents to have been reported to OSV. They were computed by joining two runs, not by installing the samples through the gateway.
- I saw the holdout's *totals* for an earlier sample before making general fixes, so it is not perfectly blind. An earlier sample may also share some packages with this one.
- Many npm misses are packages with little harmful code in them, such as registry spam. I have not measured how many.
- The "either" row is what you would get by observing **every** download, which landwaiter does not do. Strict mode observes only packages that run code during installation: 5 of the 43 missed npm samples and 5 of the 27 missed PyPI samples both do that and were exposed.
- The dataset is mostly npm and PyPI install-time malware. There is no measurement for malicious git repositories, scripts, skills or crates.
- The project's aim of stopping 99% of malicious artifacts is **not met**.

## Install time

I could not measure a reliable overhead. Three installs each of `express eslint jest` with an empty npm cache (about 390 downloads) took 32–48 s directly, 16–58 s through a new gateway, and 13–14 s through one that had seen the files. Network variation is larger than whatever the gateway adds.

## Reproduce

```sh
go build -o /tmp/lw ./cmd/landwaiter
CGO_ENABLED=0 GOOS=linux go build -o /tmp/lw-linux ./cmd/landwaiter
python3 bench/benign.py --binary /tmp/lw --n 200 --seed 3 --out benign.jsonl
bench/hard_benign.sh /tmp/lw
bench/malware/run.sh /tmp/lw-linux npm 250 3 > npm.jsonl     # needs Docker
bench/malware/run.sh /tmp/lw-linux pypi 250 3 > pypi.jsonl
```

Registries and the dataset change, so later runs will not match exactly.
