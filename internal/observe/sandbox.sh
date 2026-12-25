#!/bin/sh
# Runs inside a container without network, as a root user that has few
# capabilities. The artifact runs as "dev". It cannot read or write /log or
# this script's output, so it cannot edit what is recorded about it.
# Usage: sandbox.sh npm|wheel|sdist|script FILE SECONDS
kind=$1 file=$2 secs=$3
H=/home/dev
exec 3>&1 >/dev/null 2>&1 </dev/null

cd $H || exit 90
mkdir -p .ssh .aws .docker .kube .config/gh .config/solana .claude
c=decoy$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo $c >/log/secret
hostname >/log/hostname
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n' $c >.ssh/id_ed25519
printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' $c $c >.aws/credentials
echo "//registry.npmjs.org/:_authToken=$c" >.npmrc
echo "machine github.com login dev password $c" >.netrc
echo "https://dev:$c@github.com" >.git-credentials
echo "{\"auths\":{\"ghcr.io\":{\"auth\":\"$c\"}}}" >.docker/config.json
echo "users: [{name: dev, user: {token: $c}}]" >.kube/config
echo "github.com: {oauth_token: $c}" >.config/gh/hosts.yml
echo "[$c]" >.config/solana/id.json
echo "{\"token\":\"$c\"}" >.claude/.credentials.json
echo "export API_KEY=$c" >.bash_history
echo control >.landwaiter-control
decoys=$(find . -type f)
for f in .bashrc .profile .bash_profile .zshrc .zprofile .gitconfig; do echo "# $f" >$f; done
chown -R dev:dev $H /work
# Root owns the decoys, so their access times cannot be reset. That shows a
# read even if the file was moved or linked to hide its path from the trace.
chown root:root $decoys
chmod 644 $decoys
chmod 700 $H
find $H -type f -exec sha256sum {} + | sort -k2 >/log/before
touch -a -d "2001-01-01 00:00:00" $decoys
stat -c "%X %n" $decoys >/log/atime0

export HOME=$H USER=dev LOGNAME=dev AWS_ACCESS_KEY_ID=$c AWS_SECRET_ACCESS_KEY=$c GITHUB_TOKEN=$c NPM_TOKEN=$c \
	npm_config_userconfig=/dev/null npm_config_cache=/work/.npm npm_config_update_notifier=false npm_config_offline=true npm_config_nodedir=/usr \
	NODE_EXTRA_CA_CERTS=/etc/ssl/sandbox-ca.pem SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
	PIP_NO_INDEX=1 PIP_CACHE_DIR=/work/.pip PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_BREAK_SYSTEM_PACKAGES=1 PYTHONDONTWRITEBYTECODE=1

# step NAME COMMAND...
step() {
	n=$1
	shift
	# Output goes through a pipe that keeps only its start, so it cannot fill /log.
	{
		timeout -s KILL "$secs" strace -f --seccomp-bpf -qq -y -s 1024 --kill-on-exit -u dev \
		-e trace=open,openat,openat2,connect,sendto,sendmsg,sendmmsg,execve -o /log/$n.trace "$@" 2>&1
		echo "$n $?" >>/log/steps
	} | { head -c 60000 >/log/$n.out; cat >/dev/null; }
	su -s /bin/sh dev -c 'kill -9 -1'
}

# /in keeps the host's permissions, which may shut out dev.
cd /work
cp "/in/$file" . && chmod 644 "$file" || exit 91
step control cat $H/.landwaiter-control
# Every address leads to the sinkhole, and this proves that it records.
ip route add local default dev lo
python3 -I /sinkhole.py &
hole=$!
for i in $(seq 100); do [ -e /log/sinkhole-ready ] && break; sleep 0.1; done
curl -s -m 10 -d "$c" https://control.invalid/
case $kind in
npm)
	if [ -d /in/node_modules ]; then
		cp -R /in/node_modules /in/package.json . && chmod -R go+rX node_modules package.json && chown -R dev:dev node_modules package.json || exit 91
	else
		# Its dependencies could not be fetched, so it is put in place alone.
		su -s /bin/sh dev -c 'mkdir -p new && tar -xzf "$1" -C new --strip-components=1 && node -e "
			const fs = require(\"fs\"), n = JSON.parse(fs.readFileSync(\"new/package.json\", \"utf8\").replace(/^\ufeff/, \"\")).name
			if (!/^(@[a-z0-9~_-][a-z0-9._~-]*\/)?[a-z0-9~_-][a-z0-9._~-]*$/i.test(n)) process.exit(1)
			fs.mkdirSync(\"node_modules/\" + n, { recursive: true })
			fs.renameSync(\"new\", \"node_modules/\" + n)
			fs.writeFileSync(\"package.json\", JSON.stringify({ private: true, dependencies: { [n]: \"*\" } }))"' x "$file" || exit 91
	fi
	step install npm rebuild --foreground-scripts
	# A package without any code, such as one with only types, has nothing to load.
	step load node -e '
const fs = require("fs"), path = require("path")
const n = Object.keys(require("/work/package.json").dependencies)[0], d = "/work/node_modules/" + n
const code = fs.readdirSync(d, { recursive: true }).some((f) => /\.([cm]?js|node|wasm|sh)$/.test(f) && !f.startsWith("node_modules/"))
const p = JSON.parse(fs.readFileSync(path.join(d, "package.json"), "utf8").replace(/^\ufeff/, ""))
if (code || p.bin || p.main || p.exports) import(n).catch((e) => { console.error(e); process.exit(1) })'
	;;
wheel | sdist)
	if [ $kind = wheel ]; then
		cp -R /in/py . && chmod -R go+rX py && chown -R dev:dev py || exit 91
	else
		if [ -d /in/py ]; then
			cp -R /in/py deps && chmod -R go+rX deps || exit 91
			export PYTHONPATH=/work/deps
		fi
		step install pip install --no-deps --no-build-isolation --target /work/py "/work/$file"
		# Older versions of pip ran setup.py directly, and some packages still
		# expect that.
		if ! grep -q '^install 0$' /log/steps; then
			step legacy sh -c 'mkdir -p /work/src && cd /work/src && python3 -m tarfile -e "$1" . && cd ./*/ && exec python3 setup.py install --home=/work/legacy' x "/work/$file"
		fi
	fi
	# addsitedir also runs .pth files, as a normal start of Python would.
	step load python3 -c '
import importlib, re, site, sys
from importlib.metadata import distributions
site.addsitedir("/work/py")
norm = lambda s: re.sub(r"[-_.]+", "-", s).lower()
want = norm(sys.argv[1].split("-")[0]) if sys.argv[1].endswith(".whl") else norm(sys.argv[1])
bad = 0
for d in distributions(path=["/work/py"]):
    n = norm(d.metadata["Name"] or "")
    if n != want and not want.startswith(n + "-"): continue
    tops = {p.parts[0].removesuffix(".py") for p in d.files or [] if p.suffix == ".py" and ".." not in p.parts}
    for t in sorted(tops)[:20]:
        if t.isidentifier():
            try: importlib.import_module(t)
            except BaseException as e: bad = 1; print(t, repr(e)[:300])
sys.exit(bad)' "$file"
	;;
script) step run sh -c 'head -1 "$1" | grep -q bash && exec bash "$1"; exec sh "$1"' x "/work/$file" ;;
esac

sleep 1
kill $hole
cd $H
stat -c "%X %n" $decoys >/log/atime1
[ "$(df -k /log | awk 'NR==2{print $4}')" -gt 4096 ] || echo log >>/log/flooded
find $H -type f -exec sha256sum {} + | sort -k2 >/log/after
section() { echo "== $1"; base64 | tr -d '\n'; echo; } >&3
section steps </log/steps
section before </log/before
section after </log/after
for t in /log/*.trace; do
	n=$(basename $t .trace)
	# The full trace is mostly library files. Keep what the report uses.
	grep -E '(connect|sendto|sendmsg|sendmmsg)\(|/home/dev/\.' $t >/log/kept
	[ "$(stat -c %s /log/kept)" -lt 6000000 ] || echo $n >>/log/flooded
	head -c 6000000 /log/kept | section "trace $n"
	tail -c 2000 /log/$n.out | section "output $n"
done
section atime0 </log/atime0
section atime1 </log/atime1
touch /log/flooded && section flooded </log/flooded
section net </log/net
section secret </log/secret
section hostname </log/hostname
echo "== end" >&3
