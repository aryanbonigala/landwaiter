#!/usr/bin/env python3
"""False alarms of `landwaiter observe` on popular packages. Needs Docker and
the landwaiter-gateway image. These packages do run, inside the sandbox.
Usage: observe_benign.py LANDWAITER_BINARY COUNT_PER_ECOSYSTEM SEED > out.jsonl
WORKERS sets how many run at once (3).
"""
import concurrent.futures as cf, json, os, pathlib, random, re, subprocess, sys, tempfile

from benign import NPM_TOP, PYPI_TOP, get, npm

lw, n, seed = os.path.abspath(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])


def pypi(name):
    """The file pip would choose on the sandbox's platform."""
    files = [u for u in json.loads(get(f"https://pypi.org/pypi/{name}/json"))["urls"] if not u["yanked"]]
    arch = "aarch64" if os.uname().machine in ("arm64", "aarch64") else "x86_64"
    order = [r"-any\.whl$", rf"-(cp312-cp312|cp3\d+-abi3)-musllinux_\d_\d_{arch}.*\.whl$", r"\.tar\.gz$"]
    return next((u["url"], u["filename"]) for o in order for u in files if re.search(o, u["filename"]))


def one(job):
    eco, name = job
    row = {"eco": eco, "name": name}
    with tempfile.TemporaryDirectory() as d:
        try:
            url, file = (npm(name)[1],) * 2 if eco == "npm" else pypi(name)
            f = pathlib.Path(d, os.path.basename(file))
            f.write_bytes(get(url))
            p = subprocess.run([lw, "observe", "--json", str(f)], env=dict(os.environ, LANDWAITER_HOME=d + "/home"), capture_output=True, text=True)
            row["exit"] = p.returncode
            if p.stdout:
                r = json.loads(p.stdout)
                row.update(steps={s["name"]: s["exit"] for s in r["steps"]}, findings=[[x["rule"], x["excerpt"]] for x in r["findings"]])
            else:
                row["not_run"] = p.stderr.strip()[-200:]
        except Exception as e:
            row["error"] = f"{type(e).__name__}: {e}"[:200]
    return row


rng = random.Random(seed)
top = {"npm": re.findall(r"'([^']+)'", get(NPM_TOP).decode())[:4000], "pypi": [r["project"] for r in json.loads(get(PYPI_TOP))["rows"]][:4000]}
jobs = [(e, x) for e in top for x in rng.sample(top[e], n)]
rng.shuffle(jobs)
with cf.ThreadPoolExecutor(int(os.environ.get("WORKERS", 3))) as ex:
    for row in ex.map(one, jobs):
        print(json.dumps(row), flush=True)
