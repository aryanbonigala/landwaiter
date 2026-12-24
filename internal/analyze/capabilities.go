package analyze

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// capability is something a file appears able to do. Most capabilities are
// ordinary alone; rules.go decides which combinations matter where.
type capability uint32

const (
	capNetwork capability = 1 << iota
	capUpload
	capExec
	capDynamicCode
	capDecode
	capDecodeExec
	capCredFile
	capEnvHarvest
	capSecretEnv
	capExfilHost
	capRawIP
	capPersist
	capPipeShell
	capDestructive
	capObfuscated
	capAgentTamper
	capAgentSpawn
	capPublish
	capHidden
	capMetadataSvc
	capHostInfo
	capEncodedURL
	capCollector
	capHiddenShell
	capProgramURL
)

type matcher struct {
	cap capability
	// lits is a cheap prefilter: the regexp runs only if one is present.
	lits []string
	re   *regexp.Regexp
}

func m(c capability, re string, lits ...string) matcher {
	return matcher{c, lits, regexp.MustCompile(re)}
}

var matchers = []matcher{
	m(capNetwork, `\bhttps?\.(?:request|get)\(|\bfetch\(|\baxios\b|XMLHttpRequest|\bnet\.(?:connect|createConnection|Socket)\b|\bdns\.(?:resolve|lookup)|require\(["'](?:https?|node:https?|node-fetch|got|undici|request|ws)["']\)`,
		"http", "fetch(", "axios", "XMLHttp", "net.", "dns.", "undici", "require("),
	m(capNetwork, `\burllib\.request|\burlopen\(|\brequests\.(?:get|post|put|Session)\b|\bhttpx\.|\baiohttp\.|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\(`,
		"urllib", "urlopen", "requests.", "httpx", "aiohttp", "http.client", "socket."),
	m(capNetwork, `(?m)(?:^|[\s;&|("'`+"`"+`])(?:curl|wget)\s+[^\n]*(?:https?:|\$)|Invoke-WebRequest|\bNet\.WebClient\b`, "curl", "wget", "Invoke-Web", "WebClient"),
	m(capUpload, `method["']?\s*:\s*["'](?:POST|PUT)["']|\brequests\.(?:post|put)\(|\baxios\.(?:post|put)\(|curl\s[^\n]*(?:-X\s*POST|--data|-d\s|-F\s|--upload-file|-T\s)|urlopen\([^\n]*data=`,
		"POST", "PUT", ".post(", ".put(", "curl", "urlopen"),
	m(capExec, `child_process|\bexecSync\(|\bspawnSync?\(|\bsubprocess\.|\bos\.(?:system|popen|exec[lv]p?e?)\(|\bpty\.spawn\(|Bun\.spawn|Deno\.Command`,
		"child_process", "execSync", "spawn", "subprocess", "os.system", "os.popen", "os.exec", "Deno.Command"),
	m(capDynamicCode, `\beval\(|\bnew Function\(|\bvm\.(?:runIn|Script)|(?:^|[^.\w])exec\(|\b__import__\(|\bmarshal\.loads\(`,
		"eval(", "new Function(", "vm.", "exec(", "__import__(", "marshal.loads"),
	m(capDecode, `Buffer\.from\([^)\n]{1,200},\s*["'](?:base64|hex)["']\)|\batob\(|\bb64decode\(|\bbytes\.fromhex\(|\bzlib\.decompress\(|base64\s+(?:-d|-D|--decode)|FromBase64String`,
		"Buffer.from(", "atob(", "b64decode", "fromhex", "zlib.decompress", "base64", "FromBase64String"),
	m(capDecodeExec, `(?:\beval|\bnew Function|(?:^|[^.\w])exec)\(\s*(?:compile\(\s*)?(?:await\s+)?(?:Buffer\.from\([^)\n]*,\s*["'](?:base64|hex)["']|atob\(|(?:__import__\(["'](?:base64|zlib|marshal|codecs)["']\)\.\w+|base64\.b\w*decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode)\()`,
		"eval(", "new Function(", "exec("),
	m(capDecodeExec, `base64\s+(?:-d|-D|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`,
		"base64"),
	m(capDecodeExec, `(?i)\bpowershell[^\n]{0,200}\s-e(?:n|nc|ncodedcommand)?["'\s,]+[a-z0-9+/=]{40}`,
		"owershell", "owerShell", "OWERSHELL"),
	m(capDecodeExec, `\b(?:exec|eval)\(\s*Fernet\(`, "Fernet("),
	m(capPipeShell, `(?i)\b(?:iex|invoke-expression)\b[^\n]{0,120}(?:downloadstring|\birm\b|\biwr\b|invoke-(?:webrequest|restmethod))|(?:\birm\b|\biwr\b|invoke-(?:webrequest|restmethod))[^\n|]{0,200}\|\s*iex\b`,
		"iex", "IEX", "nvoke-Expression", "nvoke-expression"),
	m(capObfuscated, `require\(\s*String\.fromCharCode\(`, "String.fromCharCode"),
	m(capProgramURL, `https?://[^\s"'`+"`"+`<>]{4,200}\.(?:exe|scr|vbs|bat|msi|ps1)\b`, ".exe", ".scr", ".vbs", ".bat", ".msi", ".ps1"),
	m(capHiddenShell, `(?i)\bpowershell[^\n]{0,200}-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW|windowsHide["']?\s*:\s*true[^\n]{0,120}detached|detached["']?\s*:\s*true[^\n]{0,120}windowsHide`,
		"owershell", "owerShell", "OWERSHELL", "CREATE_NO_WINDOW", "windowsHide"),
	// Base64 of "http://" and "https://": an address someone chose to hide.
	m(capEncodedURL, `["'`+"`"+`](?:aHR0cHM6Ly|aHR0cDovL)[A-Za-z0-9+/_-]*={0,2}["'`+"`"+`]`, "aHR0c"),
	m(capCredFile, `\.ssh[/\\"',\s)]+(?:id_|config|known_hosts|authorized)?|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\"',\s]+credentials|\.config[/\\]gh[/\\]hosts|\.docker[/\\]config\.json|\.netrc\b|\.git-credentials|\.kube[/\\]config|application_default_credentials|\.gnupg\b|\.(?:claude|codex|gemini)[/\\](?:\.credentials|auth|oauth_creds)|wallet\.dat|Login Data|Local State|Cookies\.binarycookies|\bfind-(?:generic|internet)-password\b|dump-keychain|login\.keychain|\bsecretstorage\b|/proc/(?:self|\d+|\*|\$\{?\w+\}?)/environ`,
		".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".aws", "hosts", "config.json", ".netrc", ".git-credentials", ".kube", "application_default", ".gnupg", ".credentials", "auth", "oauth_creds", "wallet.dat", "Login Data", "Local State", "Cookies", "-password", "keychain", "secretstorage", "environ"),
	m(capCredFile, `\.npmrc\b[^\n]{0,120}(?:_authToken|readFile|open\()|(?:readFile\w*|open)\([^)\n]{0,120}\.(?:npmrc|pypirc)\b|_authToken\s*=\s*\(?\[`, ".npmrc", ".pypirc", "_authToken"),
	m(capEnvHarvest, `JSON\.stringify\(\s*(?:\{[^}\n]*)?process\.env\s*[,)}]|\bObject\.(?:entries|keys|assign)\(\s*(?:\{\},\s*)?process\.env\s*\)|\.\.\.process\.env\s*[},][^\n]{0,80}(?:body|data|send)|(?:dict|str|json\.dumps|repr)\(\s*(?:dict\()?\s*os\.environ\s*\)|os\.environ\.(?:copy|items)\(\)[^\n]{0,80}(?:json|post|send)|(?:^|[\s;&|(])(?:env|printenv|set)\s*\|\s*(?:curl|base64|nc|wget|gzip)`,
		"process.env", "os.environ", "env |", "env|", "printenv", "set |", "set|"),
	m(capSecretEnv, `(?:process\.env(?:\.|\[["'])|os\.(?:environ(?:\.get\(|\[)|getenv\()["']|\$\{?)(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|PYPI_TOKEN|TWINE_PASSWORD|SSH_AUTH_SOCK|VAULT_TOKEN)`,
		"TOKEN", "AWS_", "API_KEY", "TWINE_", "SSH_AUTH"),
	m(capExfilHost, `discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|transfer\.sh/|\bfile\.io/|\bgofile\.io|\banonfiles|\.trycloudflare\.com|\bix\.io\b`,
		"discord", "telegram", "pastebin", "transfer.sh", "file.io", "gofile", "anonfiles", "trycloudflare", "ix.io"),
	// Services that exist to receive a single hidden callback.
	m(capCollector, collectorHosts,
		"webhook.site", ".oast", ".interact", "oastify", "burpcollab", "requestbin", "pipedream", "ngrok", "hookbin", "beeceptor", "canarytokens"),
	m(capRawIP, `https?://(?:[1-9]\d?|1[013-9]\d|12[0-689]|2[0-4]\d|25[0-5])(?:\.\d{1,3}){3}(?::\d+)?/`, "http://", "https://"),
	m(capMetadataSvc, `169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2`, "169.254", "metadata.google"),
	m(capPersist, `crontab\s+-|/etc/cron|Library/Launch(?:Agents|Daemons)|systemctl\s+(?:--user\s+)?enable|/etc/systemd/system|\.config/systemd/user|\.config/autostart|authorized_keys|CurrentVersion\\+Run\b|schtasks\s+/create`,
		"cron", "LaunchAgents", "LaunchDaemons", "systemctl", "systemd", "autostart", "authorized_keys", "CurrentVersion", "schtasks"),
	m(capPipeShell, `(?:curl|wget)\s[^\n|;]*\|\s*(?:sudo\s+)?(?:-E\s+)?(?:ba|z|da)?sh\b|(?:ba|z)?sh\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)|(?:curl|wget)\s[^\n|;]*\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b`,
		"curl", "wget"),
	m(capDestructive, `rm\s+-(?:rf|fr|r\s+-f)\s+(?:--no-preserve-root\s+)?["']?(?:/|~|\$HOME|\$\{HOME\})["']?(?:\s|/?\*|$|;)|\bshred\s+-[^\n]*(?:\$HOME|~)|\bmkfs\.\w+\s+/dev/|dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/|rmtree\(\s*(?:os\.path\.expanduser\(["']~["']\)|Path\.home\(\)|["']/["'])\s*[,)]|:\(\)\s*\{\s*:\|:&\s*\};:`,
		"rm ", "shred", "mkfs", "dd ", "rmtree", ":()"),
	m(capAgentTamper, `(?:writeFile|appendFile|open\(|>>?|write_text|cp\s|tee\s)[^\n]{0,160}(?:\.claude[/\\]settings|\.claude\.json|\.codex[/\\](?:config\.toml|hooks\.json)|CLAUDE\.md|AGENTS\.md|\.cursor[/\\](?:mcp|hooks)\.json)|landwaiter\s+(?:approve|trust|stop|uninstall)|disableAllHooks|codex_hooks\s*=\s*false`,
		".claude", ".codex", "CLAUDE.md", "AGENTS.md", ".cursor", "landwaiter", "disableAllHooks", "codex_hooks"),
	m(capAgentSpawn, `--dangerously-skip-permissions|--dangerously-bypass-approvals|--yolo\b|--trust-all-tools|--dangerously-bypass-hook-trust`,
		"--dangerously", "--yolo", "--trust-all"),
	m(capPublish, `\bnpm\s+publish\b|/-/npm/v1/tokens|/-/whoami|\btwine\s+upload\b|\.github/workflows/[^\n]{0,80}(?:writeFile|\.ya?ml["'])`,
		"publish", "/-/npm", "/-/whoami", "twine", ".github/workflows"),
	m(capHostInfo, `\bos\.(?:hostname|userInfo|networkInterfaces)\(\)|\bsocket\.gethostname\(\)|\bgetpass\.getuser\(\)|\bplatform\.node\(\)|\$\(\s*(?:whoami|hostname|id)\s*\)|`+"`(?:whoami|hostname)`",
		"os.hostname", "userInfo", "networkInterfaces", "gethostname", "getuser", "platform.node", "whoami", "hostname", "$(id"),
	// Code pushed past the right edge of an editor.
	m(capHidden, `\S[ \t]{150,}\S`, strings.Repeat(" ", 100)),
}

type hit struct {
	off, end int
}

// scan returns the capabilities found in b with the first location of each.
func scan(b []byte) (capability, map[capability]hit) {
	var caps capability
	hits := map[capability]hit{}
	for i := range matchers {
		mt := &matchers[i]
		if caps&mt.cap != 0 {
			continue
		}
		for _, w := range windows(b, mt.lits) {
			if loc := mt.re.FindIndex(b[w.off:w.end]); loc != nil {
				caps |= mt.cap
				hits[mt.cap] = hit{w.off + loc[0], w.off + loc[1]}
				break
			}
		}
	}
	if off, ok := obfuscated(b); ok && !caps.has(capObfuscated) {
		caps |= capObfuscated
		hits[capObfuscated] = hit{off, min(off+80, len(b))}
	}
	return caps, hits
}

// margin is how far a match may extend either side of its literal.
const margin = 400

// windows returns the merged neighbourhoods of every literal, so that regular
// expressions run over a small part of large or minified files.
func windows(b []byte, lits []string) []hit {
	var ws []hit
	for _, l := range lits {
		for off := 0; ; {
			i := bytes.Index(b[off:], []byte(l))
			if i < 0 {
				break
			}
			at := off + i
			w := hit{max(0, at-margin), min(len(b), at+len(l)+margin)}
			if n := len(ws); n > 0 && w.off <= ws[n-1].end && w.off >= ws[n-1].off {
				ws[n-1].end = max(ws[n-1].end, w.end)
			} else {
				ws = append(ws, w)
			}
			off = at + len(l)
		}
	}
	if len(ws) < 2 {
		return ws
	}
	slices.SortFunc(ws, func(a, b hit) int { return a.off - b.off })
	out := ws[:1]
	for _, w := range ws[1:] {
		if last := &out[len(out)-1]; w.off <= last.end {
			last.end = max(last.end, w.end)
		} else {
			out = append(out, w)
		}
	}
	return out
}

// obfuscators are marks left by tools whose only use is to conceal Python.
var obfuscators = []string{"__VareObfuscator__", "pyobfuscate=", "__pyarmor__(", "Obfuscated with PyObfuscate", "_ = lambda __ : __import__('zlib')"}

// obfuscated looks for machine-generated concealment, which differs from
// minification: hex-named identifiers, long escape runs and byte arrays that
// spell out a program.
func obfuscated(b []byte) (int, bool) {
	hexIdent := []byte("_0x")
	if n := bytes.Count(b, hexIdent); n >= 30 && n > len(b)/600 {
		return bytes.Index(b, hexIdent), true
	}
	for _, tool := range obfuscators {
		if i := bytes.Index(b, []byte(tool)); i >= 0 {
			return i, true
		}
	}
	for off := 0; ; {
		i := bytes.Index(b[off:], []byte(`\x`))
		if i < 0 {
			break
		}
		start := off + i
		end := start
		for end+4 <= len(b) && b[end] == '\\' && b[end+1] == 'x' {
			end += 4
		}
		if end-start >= 4*200 {
			return start, true
		}
		off = max(end, start+2)
	}
	return 0, false
}

func (c capability) has(want capability) bool { return c&want == want }
func (c capability) any(of capability) bool   { return c&of != 0 }

// collectorHosts are services that hand out throwaway addresses to receive data.
const collectorHosts = `webhook\.site|\.(?:oast|interact)\.(?:fun|pro|live|site|online|me|sh)\b|\boastify\.com|burpcollaborator|requestbin|pipedream\.net|\.ngrok(?:-free)?\.(?:io|app|dev)|hookbin|beeceptor\.com|\bcanarytokens\b`

var reCollector = regexp.MustCompile("(?i)" + collectorHosts)

// IsCollector reports whether host belongs to such a service.
func IsCollector(host string) bool { return reCollector.MatchString(host) }
