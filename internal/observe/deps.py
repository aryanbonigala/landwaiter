"""Fetches what a Python source distribution says it needs, as wheels only, so
that nothing runs. Reading the list is all that is done with the archive. What
cannot be fetched is left out, and the run then shows whether it was needed."""
import re, subprocess, sys, tarfile, time, tomllib, zipfile
from email.parser import HeaderParser

LIMIT = 2_000_000
# A name with extras, versions and conditions. No options, URLs or paths.
PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[A-Za-z0-9._, -]*\])?\s*\(?[<>=!~0-9A-Za-z.*+, -]*\)?\s*(;[^@/\\]*)?")


def files(path):
    if path.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if i.file_size <= LIMIT:
                    yield i.filename, lambda i=i: z.read(i)
    else:
        with tarfile.open(path) as t:
            for i in t:
                if i.isfile() and i.size <= LIMIT:
                    yield i.name, lambda i=i: t.extractfile(i).read()


needs = []
try:
    for name, read in files(sys.argv[1]):
        parts = name.removeprefix("./").split("/")
        if len(parts) == 2 and parts[1] == "PKG-INFO":
            needs += HeaderParser().parsestr(read().decode(errors="replace")).get_all("Requires-Dist") or []
        elif len(parts) == 2 and parts[1] == "pyproject.toml":
            needs += tomllib.loads(read().decode()).get("build-system", {}).get("requires", [])
        elif parts[-1] == "requires.txt" and parts[-2].endswith(".egg-info"):
            needs += read().decode(errors="replace").split("\n[")[0].splitlines()
except Exception as e:
    print("could not read the list of requirements:", e)
needs = list(dict.fromkeys(n.strip() for n in needs if isinstance(n, str) and "extra ==" not in n and PLAIN.fullmatch(n.strip())))[:100]
pip = ["pip", "install", "--quiet", "--only-binary=:all:", "--target=/workspace/py", "--upgrade"]
end = time.time() + 90


def fetch(what):
    try:
        return subprocess.run(pip + what, timeout=max(1, end - time.time())).returncode == 0
    except subprocess.TimeoutExpired:
        return False


if needs and not fetch(needs):
    for n in needs:
        if time.time() < end:
            fetch([n])
