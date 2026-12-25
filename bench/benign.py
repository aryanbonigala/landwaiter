#!/usr/bin/env python3
"""Measure how often landwaiter stops popular, presumed-benign packages.

Downloads archives and scans them offline. Nothing is installed or executed.
Packages are assigned to "tune" or "holdout" by a hash of their name, so the
split cannot be adjusted after seeing results.
"""
import argparse, concurrent.futures as cf, hashlib, json, os, random, subprocess, sys, tempfile, time, urllib.parse, urllib.request

PYPI_TOP = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
NPM_TOP = "https://unpkg.com/npm-high-impact@latest/lib/top-download.js"
MAX = 40 << 20


def get(url, limit=200 << 20):
    req = urllib.request.Request(url, headers={"User-Agent": "landwaiter-bench"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read(limit)


def split(name):
    return "holdout" if hashlib.sha256(name.encode()).digest()[0] & 1 else "tune"


def npm(name):
    m = json.loads(get("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@") + "/latest"))
    return m["version"], m["dist"]["tarball"], ".tgz"


WHEELS = False


def pypi(name):
    m = json.loads(get(f"https://pypi.org/pypi/{name}/json"))
    if WHEELS:
        # What pip prefers on most machines: a wheel for any system, then one for
        # Linux, then the source.
        order = ("-any.whl", "manylinux", ".whl", "")
        f = next(f for o in order for f in m["urls"] if o in f["filename"])
    else:
        f = ([f for f in m["urls"] if f["packagetype"] == "sdist"] or m["urls"])[0]
    if f["size"] > MAX:
        raise ValueError("too large")
    return m["info"]["version"], f["url"], os.path.basename(f["url"])


def one(job):
    eco, name, binary, tmp = job
    try:
        version, url, suffix = (npm if eco == "npm" else pypi)(name)
        data = get(url, MAX + 1)
        if len(data) > MAX:
            raise ValueError("too large")
    except Exception as e:
        return {"eco": eco, "name": name, "error": str(e)}
    path = os.path.join(tmp, hashlib.sha256(url.encode()).hexdigest() + "-" + suffix)
    with open(path, "wb") as f:
        f.write(data)
    t = time.time()
    p = subprocess.run([binary, "scan", "--json", "--kind", eco, path], capture_output=True, text=True)
    ms = (time.time() - t) * 1000
    os.unlink(path)
    if p.returncode not in (0, 3):
        return {"eco": eco, "name": name, "error": p.stderr.strip()}
    r = json.loads(p.stdout)
    fs = [f for f in r["evidence"]["static"]["findings"] or [] if f["severity"] in ("high", "critical")]
    return {"eco": eco, "name": name, "version": version, "split": split(name), "verdict": r["decision"]["verdict"], "ms": ms, "bytes": len(data),
            "findings": [{k: f.get(k) for k in ("rule", "severity", "path", "line", "excerpt")} for f in fs]}


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--binary", required=True)
    a.add_argument("--n", type=int, default=200, help="packages per ecosystem")
    a.add_argument("--top", type=int, default=3000, help="sample from this many most-downloaded packages")
    a.add_argument("--seed", type=int, default=1)
    a.add_argument("--wheels", action="store_true", help="scan the wheels that pip installs instead of source distributions")
    a.add_argument("--out", required=True)
    a = a.parse_args()
    global WHEELS
    WHEELS = a.wheels
    js = get(NPM_TOP).decode()
    npm_names = json.loads(js[js.index("["): js.rindex("]") + 1].replace("'", '"').replace(",\n]", "\n]"))
    pypi_names = [r["project"] for r in json.loads(get(PYPI_TOP))["rows"]]
    rng = random.Random(a.seed)
    jobs = [("npm", n) for n in rng.sample(npm_names[: a.top], a.n)] + [("pypi", n) for n in rng.sample(pypi_names[: a.top], a.n)]
    with tempfile.TemporaryDirectory() as tmp, cf.ThreadPoolExecutor(4) as ex:
        rows = list(ex.map(one, [(e, n, os.path.abspath(a.binary), tmp) for e, n in jobs]))
    with open(a.out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    ok = [r for r in rows if "error" not in r]
    print(f"scanned {len(ok)} of {len(rows)} ({len(rows) - len(ok)} skipped: unavailable or over {MAX >> 20} MB)")
    for s in ("tune", "holdout"):
        for eco in ("npm", "pypi"):
            g = [r for r in ok if r["split"] == s and r["eco"] == eco]
            bad = [r for r in g if r["verdict"] != "APPROVED"]
            print(f"{s:8} {eco:5} {len(bad):3} of {len(g):3} stopped")
    ms = sorted(r["ms"] for r in ok)
    print(f"scan time ms: median {ms[len(ms) // 2]:.0f}, p95 {ms[int(len(ms) * .95)]:.0f}, max {ms[-1]:.0f}")


if __name__ == "__main__":
    sys.exit(main())
