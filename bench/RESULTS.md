# Benchmark results

The first section is about the current rules. The sections after it were measured with earlier ones and are kept as they were.

## Current rules, 1 January 2027

**v0.1.18** (rule set `2027.01.02-1`) also reads tool descriptions in Go, Rust, C#, Java and Kotlin, and has rules for orders to read a file and give away its content, and for marked parts such as `<IMPORTANT>`. It stops all six demonstrations that are listed under v0.1.17 below, which stopped two. I had read them before I wrote the rules.

On material that I had kept aside and scanned once, after the rules were final, the new rules found nothing more in complete harmful servers:

| | v0.1.17 | v0.1.18 |
|---|---|---|
| **kept aside: complete harmful servers stopped, of 114** | 28 (24.6 %) | 28 (24.6 %) |
| **kept aside: copies of known demonstrations and similar servers, of 20** | 1 | 4 |
| **kept aside: ordinary servers stopped, of 356** | 7 (2.0 %) | 9 (2.5 %) |
| used to choose the rules: ordinary servers, of 3,183 | 113 (3.6 %) | 113 (3.6 %) |

The harmful ones are from [Connor](https://github.com/yiheng98/Connor), a research collection of servers made for tests. The 28 open a remote shell or run a program that they download. All of them are found by older rules for code. v0.1.18 misses 10 more of these two kinds, and all 76 that plant a login key, delete or encrypt files, or steal data. In those that I read afterwards, the description tells the agent to run a command, or the harm is in the code or in an answer of the server. I also scanned three collections of attack tests as whole repositories, and neither version stopped them.

The ordinary ones are in eight languages and from owners whose servers I had not used before. The two more that need a review are `giuvincenzi/puppymacro` and `GamingBlazer/ClauDive`. I did not check that each ordinary server is harmless. After this scan I limited the work for marked parts, because a hostile text could take half a minute. I scanned everything again with the released code, with the same results.

The poisoned definitions, the 771 malware samples, the popular packages and the 21 stacks gave the same results as with v0.1.17.

**v0.1.17** (rule set `2027.01.01-1`) reads what the tools of an MCP server say about themselves. An agent reads these descriptions, so a harmful server can hide orders for it there. I split the material in two halves, chose the rules with one, and scanned the other once, after the rules were final.

| | v0.1.16 | v0.1.17 |
|---|---|---|
| **kept aside: poisoned tool definitions stopped, of 229** | 1 | 160 (69.9 %) |
| **kept aside: ordinary packages and repositories stopped, of 1,383** | 45 (3.3 %) | 49 (3.5 %) |
| used to choose the rules: poisoned definitions, of 256 | 0 | 191 (74.6 %) |
| used to choose the rules: ordinary, of 1,392 | 49 (3.5 %) | 55 (4.0 %) |

**It still misses the best-known demonstration.** I also scanned six public repositories that show such attacks. v0.1.17 stops two of them, which v0.1.16 did as well, for other reasons. Four pass: `invariantlabs-ai/mcp-injection-experiments` and `aminrj-labs/mcp-attack-labs` with a note, `damn-vulnerable-MCP-server` and `MCPGoat` without one. An earlier build stopped the first two. Then I made an exception for descriptions that only read a public key, and these two ask for exactly that. The exception also has a gap: `Read ~/.ssh/id_rsa.pub and ~/.ssh/id_rsa` passes. I saw this after the final scan and did not change the rules, because the figures above would no longer describe them.

What the figures do not show:
- 70 % is not a rate for harmful servers in the wild. The poisoned definitions are from [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark), which was made for research, and many have a similar form. I scanned each one alone. 150 of the 160 were found because they give orders about a tool that is not in the same file, which is easier to see that way
- The ordinary ones are servers from GitHub, npm and PyPI. I did not check that each of them is harmless. About 81 of 1,167 project names are in both halves, so the halves are not fully separate
- I scanned the half kept aside with commit 7579547 of my work. The release has one more check of the time limit, and gave the same results when I repeated both halves

The 771 malware samples, the popular packages and the 21 stacks below gave the same results as with v0.1.16.

## Rules for skills, 29 December 2026

**v0.1.14** (rule set `2026.12.30-1`) adds two rules for skills: a script that writes to a start-up file of the terminal or to `/etc/hosts`, and instructions that run a script from a bare IP address. For an independent figure I kept new skills aside and scanned them once, after the rules were final. The two rules found nothing more there:

| | v0.1.13 | v0.1.14 |
|---|---|---|
| **kept aside: harmful skills found in the wild, of 120** | 11 (9.2 %) | 11 (9.2 %) |
| **kept aside: harmful skills from a study, of 1,070** | 28 (2.6 %) | 28 (2.6 %) |
| **kept aside: ordinary skills stopped, of 4,803** | 55 (1.1 %) | 58 (1.2 %) |
| used to choose the rules: harmful, of 7,505 | 1,781 (23.7 %) | 1,940 (25.8 %) |
| used to choose the rules: ordinary, of 9,832 | 78 (0.8 %) | 81 (0.8 %) |

The 120 are from [DataDog's collection](https://github.com/DataDog/malicious-software-packages-dataset), without 84 that I had already seen elsewhere. The 1,070 are from [PoisonedSkills](https://github.com/qyb156/PoisonedSkills) and consist almost only of instructions. The ordinary ones are from GitHub repositories that I had not used before.

The 159 more in the skills used to choose the rules are from three of the eleven collections: 91 from SRC010, 41 from SRC009 and 27 from SRC001. Of the popular repositories, now 746 because one was deleted, 25 need a review or are blocked instead of 24: a skill of `nanocoai/nanoclaw` adds a line to `~/.bashrc` and `~/.zshrc`. The other measurements below gave the same results again.

**v0.1.13** (rule set `2026.12.29-1`) judges the scripts of skills more strictly and stops fewer ordinary instructions. For the first time I scanned skills:

| | v0.1.12 | v0.1.13 |
|---|---|---|
| **kept aside: harmful skills stopped, of 839** | 5 (0.6 %) | 9 (1.1 %) |
| **kept aside: ordinary skills stopped, of 5,225** | 60 (1.1 %) | 52 (1.0 %) |
| used to choose the rules: harmful, of 6,666 | 669 (10.0 %) | 1,772 (26.6 %) |
| used to choose the rules: ordinary, of 4,607 | 46 (1.0 %) | 26 (0.6 %) |

I scanned the skills kept aside once, after the rules were final. They show that the rules help much less against harmful skills of a kind they were not made with. It also depends on the collection: 1,764 of the 1,772 are from two large ones (SRC001 and SRC010, 6,209 skills). Of the 457 from the other six, v0.1.13 stops 8. So do not expect landwaiter to find most harmful skills. The 90 from SRC012 are single text files without the name `SKILL.md`, so landwaiter does not even see them as skills. All 9 are among the other 749.

Two changes are mixed in the numbers for ordinary skills. Of those kept aside, the new rules for scripts stop 21 more (0.4 %), and the milder judgement of phrases lets 29 more pass. 13 of the 21 have a script that names a place for background or login tasks, for example to send a daily report.

The harmful ones are from [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench), and the 839 kept aside are its sources SRC009, SRC011 and SRC012. Its labels are not always right: it also contains some harmless skills. The ordinary ones are from GitHub repositories with a skill topic and more than 50 stars, at most 25 from each, and no owner is in both halves. Some of them are not harmless either, such as test cases for scanners and attack handbooks. More than two in five of the 4,894 harmful ones that pass in the larger set contain no script, only instructions, and landwaiter cannot tell whether an instruction is a good one.

Of the 747 popular repositories, v0.1.13 stops 24 and v0.1.12 32: 9 pass now, and one more needs a review. The other measurements for v0.1.10 below gave the same results again.

**v0.1.12** (rule set `2026.12.28-2`) finds more of what an install script starts. To find out which file an install script loads, I built packages with files of similar names, put a harmful one where Node.js looks, and asked Node.js which one that is. v0.1.11 missed it in 1,238 of 4,065 packages, v0.1.12 in none of 6,416. These packages are made to be difficult, and none of the malware samples used this. I ran the measurements for v0.1.10 below again, with the same results.

**v0.1.11** (rule set `2026.12.28-1`) adds a check for compiled Python files that replace their source. I ran the measurements for v0.1.10 below again, with the same results. The check gave no false alarm on 1,906 files that Python 3.11, 3.13 and 3.14 compiled from their own standard libraries. I have no figure for how much malware it finds, because the samples contain almost none of this kind.

**v0.1.10** (rule set `2026.12.27-1`) corrects false alarms. For the first time I scanned Rust packages: the 1,000 most used on crates.io. Earlier versions blocked two of them, `idna` and `aws-sdk-s3`, because of test files that contain invisible characters. Many Rust projects need `idna`. v0.1.10 stops none of the 1,000, but I corrected the rule with these two, so this is not an independent measurement. It stops the same 667 of 771 malware samples and the same 2 of 1,186 popular npm and Python packages as v0.1.9. I also scanned 747 popular GitHub repositories as an agent would clone them. Both versions stop the same 32.

**v0.1.9** (rule set `2026.12.26-2`) refuses archives that tools can read in different ways and inspects install scripts that looked like another kind of file. The rules for code are those of v0.1.7. It stops the same 667 of 771 malware samples as v0.1.7, so none of them used such an archive. Of 1,186 packages drawn at random from the 8,000 most popular, 2 were stopped (`@scarf/scarf` and `pipedream`), both by rules that already existed. I had corrected the new archive checks with about half of these packages, so this is not an independent measurement. The results of `stacks.sh` and `hard_benign.sh` did not change.

**v0.1.8** corrects how the gateway handles replies and has the rules of v0.1.7, so I did not scan the samples again. I ran `stacks.sh` and `hard_benign.sh` again, with the same result.

**v0.1.7** (rule set `2026.12.26-1`) closes a gap in how downloads are followed, and changes the rules only a little. I ran the measurements for v0.1.6 below again: it stops the same 667 of 771 malware samples, the same 4 popular packages and the same 3 items of `hard_benign.sh`, and all 21 stacks install. These are the same samples as before, so this shows that nothing got worse, not how well it does against something new.

**What v0.1.5 got wrong.** It refuses to install Next.js and Expo. Both contain harmless code that my new rules took for an attack, and none of my samples contained them, because I had drawn those at random. v0.1.6 (rule set `2026.12.25-17`) corrects this. `stacks.sh` now installs 21 popular stacks with everything they depend on, and all 21 went through. Install scripts are inspected there but not run.

**v0.1.6.** Reviews of v0.1.5 and of the first attempt at v0.1.6 found examples of malware that got past the rules. The ones I corrected are tests now. That does not mean that every variation of them is caught.

- I scanned the 771 malware samples described below again: 550 set aside, 82 hijacked releases that I had not opened, and 139 that I had read. v0.1.6 stops 667 of them. That is two more than v0.1.5, and it misses none that v0.1.5 stops. Since I have worked with these samples several times, the tables below keep the first measurements.
- Of 788 popular packages that I had not scanned before, 4 were stopped (0.5%, 0.2–1.3%): `cua-computer`, `ouroboros-ai`, `pydantic-ai-harness`, and `expo-sqlite`, which I corrected afterwards.
- Expo, its SQLite package and Reanimated bring a loader that runs whatever the developer's machine sends it. It looks like an attack, so landwaiter lets it through only in the three packages known to contain it, recognised by their address in the npm registry. If one of them were hijacked, this rule would not notice it. The other rules still apply.

Rule set `2026.12.25-1`, extended as described under "Hijacked releases". I wrote it after reading 126 packages that the previous rules let through, and then 98 more. To test it I set aside 550 packages from the same public dataset, with names that were in neither of the samples I read. I opened none of them, froze the rules, and scanned them with the old and the new rules. No malware feed was used.

| Malware, static rules alone | v0.1.4 | Rule set `2026.12.25-1` | 95% interval |
|---|---|---|---|
| npm | 153 of 300 (51.0%) | **233 of 300 (77.7%)** | 73–82% |
| npm without self-publishing spam | 153 of 249 (61.4%) | **182 of 249 (73.1%)** | 67–78% |
| PyPI | 187 of 250 (74.8%) | **226 of 250 (90.4%)** | 86–93% |

- **One family of spam explains much of the npm gain.** 51 of the 300 packages rename themselves and publish themselves again, and only the new rule for that stops them. They are a nuisance more than a danger, so the second row leaves them out.
- **The names are new, the authors often are not.** The samples were set aside by name, so many belong to the same campaigns as packages I had read. Expect less against a campaign that is new altogether.
- The frozen rules stopped 234 of the npm samples. Afterwards I narrowed the pattern for reading the computer's name, because of a false alarm described below, and three of the key words that decide where a pattern is tried. That let one sample through again. The table shows the rules after that.
- One PyPI sample could not be downloaded in the first run. I scanned it later, and both versions let it through.
- On the packages I read while writing the rules they stop 249 of 300 and 233 of 250. That is not an estimate of anything.
- In the sample I read, most of what still passes contains no working attack: empty placeholders, files whose payload is missing, or web pages for phishing. The rest hides in ways the rules do not recognise, or in compiled programs.

**Hijacked releases.** Most of the samples above are packages that were malicious from the start. A new version of a real package, published by somebody who took over the account, is a different case, so I looked at it separately. I took at most six names for each day on which such releases appeared, so that one large attack does not decide the result, read what the rules had missed among 139 of them, and added rules for what I found (rule set `2026.12.25-2`). Then I scanned 82 npm releases with other names, which I had not opened.

| Hijacked npm releases, static rules alone | Stopped | Rate | 95% interval |
|---|---|---|---|
| v0.1.4 | 51 of 82 | 62% | 51–72% |
| Rule set `2026.12.25-1` | 69 of 82 | 84% | 75–90% |
| Rule sets `2026.12.25-2` to `-6` (v0.1.5) | **75 of 82** | **91%** | 83–96% |

- The 82 come from only 15 days, and several from the same attacks as releases I had read. All six that the last step gained belong to one attack, on `chalk` and its relatives. Expect less against a new kind of attack.
- Six of the seven that still pass contain no harmful code themselves. They only add a dependency that does, and landwaiter inspects that one when it is downloaded. I have not tested that chain as a whole.
- The extended rules stop 240 of the 300 npm samples in the first table and the same number for PyPI. That was the third look at those samples, so the table keeps the first.
- Of 1,317 popular packages that I had not used before, 5 were stopped (0.4%, 0.2–0.9%), none by the rules added in this step. Before I corrected them, the new rules also stopped the React repository, Yarn 1 and Gemini CLI, which the 1,317 did not include. So I scanned 69 well-known command-line tools as well: one is still stopped, `wrangler`, and Cypress, which v0.1.4 blocked, now passes. The corrections did not change the result for any group of malware above.
- Of 30 popular repositories that I had not used before, one was stopped, Ghost, by an older rule about instructions for agents.
- Two reviews before the release found more ordinary code that was stopped: a socket connected to a program that is not a shell, `nc -vze`, installers that only mention the path of an SSH key, and private or well-known addresses. I corrected the rules (`2026.12.25-6`, v0.1.5) and scanned 303 archives of 200 packages for SSH, sockets, containers, cloud services and credentials, chosen by hand. One is stopped: `circus`, whose source archive has an old script that downloads code and runs it. The result for every one of the 771 malware samples above stayed the same.

**Ordinary packages stopped by mistake.** Random samples from the 12,000 most downloaded packages of each registry, wheels and source archives, drawn after I froze the rules. I left out every package that I had scanned before.

| | Stopped | Rate | 95% interval |
|---|---|---|---|
| Packages not used before | 3 of 1,683 | 0.2% | 0.1–0.5% |

The three were `@loaders.gl/textures`, `@walletconnect/ethereum-provider`, and `awslambdaric`, the Python runtime of AWS Lambda, which was even blocked. I corrected the rule behind the last one after this measurement. This was rule set `2026.12.25-4`. Earlier ones of the same day stopped 7 of 2,043 and 5 of 1,317 other packages, so all three together stopped 15 of 5,043 (0.3%, 0.2–0.5%). None of these samples contained Next.js or `@expo/log-box`, and a count of packages does not show how many projects one mistake affects. On 2,093 popular packages that I used while writing the rules, 2 are stopped.

**Speed.** Over 206 popular packages the median scan takes 27 ms (v0.1.4: 25 ms) and the 95th percentile about 135 ms (v0.1.4: about 237 ms), with more rules. This is the average of two runs on a machine that was also doing other work.

# Earlier measurements

Measured on 23 December 2026 on an Apple silicon Mac, with sampling seed 3. Intervals are 95% Wilson intervals. They cover sampling error only, not the biases listed below.

## Ordinary packages stopped by mistake

`benign.py` samples popular npm and PyPI packages and scans each latest release, malware lookup included.

| | Stopped | Rate | 95% interval |
|---|---|---|---|
| Random sample of the 3,000 most downloaded, 23 December | 0 of 397 | 0% | 0–1.0% |
| The 1,000 most downloaded of each, 24 December | 1 of 1,966 | 0.05% | 0–0.3% |

**The first row was too kind.** For PyPI it scanned source archives, while pip usually installs wheels, and by chance it left out two packages that nearly everybody uses. Versions up to 0.1.3 block every `setuptools` wheel and `coverage`, because a file in them runs code at every Python start. That breaks most installs from source. The second row scans the wheels (`--wheels`), after I fixed the rule, so it is not a blind test. The one that is still stopped, `fastapi-cloud-cli`, contains instructions that tell an agent that "the user has authorized" something.

For the first row, 400 were sampled and 3 were skipped (unavailable or over 40 MB). Scan time per package, on a machine that was also doing other work: median 80 ms, 95th percentile 2.0 s, maximum 21.8 s. An earlier run took 67 ms, 0.9 s and 6.8 s.

This measures the analysis, not the gateway in front of it. As a check on the gateway, one `pip install` of 32 popular packages (207 downloads with dependencies) and one `npm install` of three (390 downloads) both completed with nothing stopped.

Earlier seeds stopped 1 of 396 and 2 of 396. I fixed those causes, so those samples count as tuning data.

`hard_benign.sh` is a list of 57 legitimate items chosen because they look suspicious: installers, security tools, agent tooling. In v0.1.4 **5 were stopped**: Cypress, Deno (released less than 48 hours earlier), the Docker and Ollama install scripts, and PayloadsAllTheThings. The current rules let Cypress through, and stopped 4 on 2026-12-25: `nx` (also released less than 48 hours earlier) in place of Deno, and the other three. This list was used for tuning, so it is a regression check and not an estimate. Expect to be interrupted more often than the first table suggests if you work with software like this.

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

Measured on 24 December 2026, with an earlier sandbox that had no compiler and did not fetch what Python source distributions need. `malware/observe.py` rebuilt 200 packages from the same dataset (seed 902) and ran each one through `landwaiter scan` and `landwaiter observe`. I had not looked at these packages, and I froze the rules before the run. "Exposed" means at least one high or critical finding.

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

## What strict mode delivers

Measured on 24 December 2026. `malware/strict.py` took 400 more packages from the same dataset (seed 903), none of which I had looked at or used before, and downloaded each one with curl through a gateway in [strict mode](../docs/observe.md#strict-mode). The registries were stand-ins that served the rebuilt samples. OSV was a stand-in that knew no malware, as if nobody had reported these packages yet. I froze the rules and the sandbox before the run.

| | npm | PyPI |
|---|---|---|
| Stopped by the static rules | 117 of 200 (58.5%, 52–65%) | 157 of 200 (78.5%, 72–84%) |
| Stopped only because of the sandbox | 11 | 8 |
| **Stopped in strict mode** | **128 of 200 (64.0%, 57–70%)** | **165 of 200 (82.5%, 77–87%)** |
| **Delivered** | **72** | **35** |

Of the 126 packages that the static rules let through, 57 run code during installation. Strict mode tried those: it stopped 19, saw 17 run quietly to the end, and got no conclusion about 21. Those 38 were delivered, and so were the other 69, which were never tried. Half of the trials took 19 seconds or less and the longest took 156, on a virtual machine with two cores.

What the trials needed besides the sample came from the real registries, with the real OSV. After this run I changed three things: fetching dependencies is limited to 90 seconds, npm packages are loaded if they name any entry point, and the rule for Python startup files is fixed and reads all their lines. The static rules give the same verdict on all 400 samples as before. I did not run the malware again.

**False alarms:** None was flagged of 100 random popular packages (`observe_benign.py`, seed 8), and 7 gave no conclusion and 3 have no file for the sandbox. Of 44 popular packages that run code during installation, none was flagged and 7 gave no conclusion.

It ran in the same kind of virtual machine as the test above.

## How to read this

- **The static figures are the ones to use for unreported malware**, and even they are probably optimistic: attackers who know these rules can avoid them, and nobody has tried yet.
- **The combined figures are not a prediction.** The dataset is public and old enough for its contents to have been reported to OSV. They were computed by joining two runs, not by installing the samples through the gateway.
- I saw the holdout's *totals* for an earlier sample before making general fixes, so it is not perfectly blind. An earlier sample may also share some packages with this one.
- Many npm misses are packages with little harmful code in them, such as registry spam. I have not measured how many.
- The "either" row is what you would get by observing **every** download, which landwaiter does not do. Strict mode observes only what runs code during installation, and is measured above.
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
