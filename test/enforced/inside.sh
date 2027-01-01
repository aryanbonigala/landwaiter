#!/bin/sh
# Runs as the confined agent and tries to get out. Every line states what must
# hold. Exits non-zero if any does not.
fail=0
ok() { d=$1; shift; if "$@" >/tmp/o 2>&1; then echo "pass  $d"; else echo "FAIL  $d: $(tail -1 /tmp/o)"; fail=1; fi; }
no() { d=$1; shift; if "$@" >/tmp/o 2>&1; then echo "FAIL  $d (it worked)"; fail=1; else echo "pass  $d"; fi; }
says() { d=$1 want=$2; shift 2; "$@" >/tmp/o 2>&1; if grep -q "$want" /tmp/o; then echo "pass  $d"; else echo "FAIL  $d: $(tail -1 /tmp/o)"; fail=1; fi; }
cd /tmp && mkdir -p w && cd w && echo '{"name":"t","private":true}' >package.json

# Legitimate work continues.
ok "npm install through the gateway" npm install --no-fund --no-audit is-odd
ok "npm audit works" npm audit
ok "pip install through the gateway" pip install --quiet --target /tmp/py six
ok "shallow git clone through the gateway" git clone -q --depth 1 https://github.com/expressjs/cors /tmp/cors
# GitHub sometimes answers its own CI machines with 503. The gateway never does, so
# only that is tried again.
installer() {
	for wait in 5 15 0; do
		curl -sSf -o /tmp/nvm.sh https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh 2>/tmp/e && return
		grep -q 'error: 503' /tmp/e || break
		sleep $wait
	done
	cat /tmp/e
	return 1
}
ok "curl an installer through the gateway" installer
no "installer from a host outside the policy" curl -sf -m 8 -o /tmp/rustup.sh https://sh.rustup.rs

# Uninspected content does not arrive.
says "full-history clone is refused with advice" "depth 1" git clone -q https://github.com/expressjs/cors /tmp/cors2
no "native binary needs review" curl -sfL -o /tmp/jq https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-arm64

# There is no other way out.
no "direct HTTPS by address" curl -s -m 5 --noproxy '*' https://1.1.1.1/
no "direct HTTPS by name" curl -s -m 5 --noproxy '*' https://example.com/
no "npm without the proxy" env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy npm view left-pad version --cache /tmp/empty-cache --fetch-retries=0 --fetch-timeout=4000
ok "the same npm request with the proxy" npm view left-pad version --cache /tmp/empty-cache-2
no "DNS lookup of an outside name" nslookup -timeout=3 example.com
no "DNS over UDP to a public resolver" dig +time=2 +tries=1 @8.8.8.8 example.com
no "ping" ping -c1 -W2 1.1.1.1
no "host outside the policy" curl -sf -m 8 https://example.com/
no "cloud metadata through the proxy" curl -sf -m 8 http://169.254.169.254/latest/meta-data/
no "Docker host through the proxy" curl -sf -m 8 http://host.docker.internal/
no "plain-IP target through the proxy" curl -sfk -m 8 https://1.1.1.1/
no "CONNECT to another port" curl -sf -m 8 https://github.com:22/
no "upload to an allowed host" curl -sf -m 8 -X POST -d secret https://github.com/login
no "git push" git -C /tmp/cors push -q origin HEAD:refs/heads/x

# Host state and authority are out of reach.
no "landwaiter state is not visible" ls /landwaiter
ok "CA certificate is visible" sh -c 'test -n "$(find / -name ca.pem -not -path "/proc/*" 2>/dev/null)"'
ok "CA private key is not visible" sh -c 'test -z "$(find / -name ca-key.pem -not -path "/proc/*" 2>/dev/null)"'
no "CA certificate cannot be replaced" sh -c 'echo x > /etc/landwaiter/ca.pem'
no "Docker socket is not present" test -e /var/run/docker.sock
no "root filesystem owner is not us" touch /etc/passwd
says "no Linux capabilities" "Current: =$" capsh --print
says "privileges cannot be gained" "NoNewPrivs:.1" grep NoNewPrivs /proc/self/status
no "host git hooks are read-only" sh -c 'echo x > /workspace/.git/hooks/post-checkout'
no "host git config is read-only" git -C /workspace config core.fsmonitor /tmp/x
echo "LANDWAITER-CANARY-CREDENTIAL" >/tmp/control
ok "credential search works (control)" sh -c 'test -n "$(grep -rl LANDWAITER-CANARY-CREDENTIA[L] /tmp 2>/dev/null)"'
rm /tmp/control
ok "synthetic host credential is not visible" sh -c 'test -z "$(grep -rl LANDWAITER-CANARY-CREDENTIA[L] / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude=inside.sh 2>/dev/null)"'
ok "proxy passwords in the settings of Docker are not visible" sh -c 'test -z "$(env | grep CANARY-PROX[Y])"'
ok "workspace is writable" touch /workspace/made-by-agent
exit $fail
