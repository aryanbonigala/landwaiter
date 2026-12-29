package analyze

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// capability is something a file appears able to do. Most capabilities are
// ordinary alone; rules.go decides which combinations matter where.
type capability uint64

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
	capHiddenName
	capHiddenCode
	capFetchRun
	capFetchProgram
	capReverseShell
	capDropHost
	capBotToken
	capDetached
	capUnquarantine
	capPublicIP
	capRename
	capObfuscator
	capTempProgram
	capPlainProgram
	capGivenRequire
	capDisguised
	capDecrypt
	capOffscreenCode
	capScriptURL
	capScrambled
	capUsesKey
	capSocketPipe
	capSpawnShell
	capStartFile
	capFileWrite
	capNetworkToo // the other place of capNetwork, see also
)

type matcher struct {
	cap capability
	// lits is a cheap prefilter: the regexp runs only if one is present.
	lits []string
	re   *regexp.Regexp
	// too belongs to the matcher before it. Both places count.
	too bool
}

func m(c capability, re string, lits ...string) matcher {
	return matcher{cap: c, lits: lits, re: regexp.MustCompile(re)}
}

func also(m matcher) matcher {
	m.too = true
	return m
}

// publicIP leaves out private addresses, and those that start with 1 to 10,
// which are mostly version numbers and well-known name servers.
const publicIP = `(?:(?:1[1-9]|[2-9]\d|1[013-68]\d|12[0-689]|17[013-9]|19[013-9]|2[01]\d|22[0-3])\.\d{1,3}|172\.(?:\d|1[0-5]|3[2-9]|[4-9]\d|[12]\d\d)|192\.(?:\d{1,2}|1[0-57-9]\d|16[0-79]|2\d\d))(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){2}`

// publicHost is for the place of a host in an address, where a version number is not expected.
const publicHost = `(?:(?:[2-7]\.\d{1,3}|1\.(?:[2-9]|\d{2,3})|8\.(?:[0-79]|\d{2,3})|9\.(?:[0-8]|\d{2,3}))\.\d{1,3}\.\d{1,3}|` + publicIP + `)`

const keyFiles = `(?:\.ssh[/\\"',\s)]|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\"',\s]+credentials|\.config[/\\]gh[/\\]hosts|\.docker[/\\]config\.json|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.kube[/\\]config|application_default_credentials|\.gnupg\b|\.(?:claude|codex|gemini)[/\\](?:\.credentials|auth|oauth_creds)|wallet\.dat|Login Data|Local State|login\.keychain)`

var keyLits = []string{".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".aws", "gh/hosts", `gh\hosts`, ".docker", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".kube", "application_default", ".gnupg", ".claude", ".codex", ".gemini", "wallet.dat", "Login Data", "Local State", "login.keychain"}

var quotedDigits = strings.Split(`"1 "2 "3 "4 "5 "6 "7 "8 "9 '1 '2 '3 '4 '5 '6 '7 '8 '9`, " ")

var matchers = []matcher{
	m(capNetwork, `\bhttps?\.(?:request|get)\(|\bfetch\(|\baxios\b|XMLHttpRequest|\bnet\.(?:connect|createConnection|Socket)\b|\bdns\.(?:resolve|lookup)|require\(["'](?:https?|node:https?|node-fetch|got|undici|request|ws)["']\)`,
		"http", "fetch(", "axios", "XMLHttp", "net.", "dns.", "undici", "require("),
	m(capNetwork, `\burllib\.request|\burlopen\(|\brequests\.(?:get|post|put|Session)\b|\bhttpx\.|\baiohttp\.|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\(`,
		"urllib", "urlopen", "requests.", "httpx", "aiohttp", "http.client", "socket."),
	m(capExec, `\bimport subprocess as \w`, "import subprocess as"),
	m(capNetwork, `\bcurl\s[^\n]{0,100}\s\d{1,3}(?:\.\d{1,3}){3}\b`, "curl "),
	m(capNetwork, `\brequests\.[sS]ession\(`, "requests."),
	m(capNetwork, `["'](?:curl|wget|nslookup)(?:\.exe)?["']\s*,|\b(?:nslookup|dig)\s[^\n]{0,80}\$|\bgetaddrinfo\(\s*f["']`, "curl", "wget", "nslookup", "dig ", "getaddrinfo"),
	m(capNetwork, `(?m)(?:^|[\s;&|("'`+"`"+`])(?:curl|wget)\s+[^\n]*(?:https?:|\$)`, "curl", "wget"),
	// Not above: each of these would make a search for all places read the rest of the line again.
	also(m(capNetwork, `Invoke-WebRequest|\bNet\.WebClient\b`, "Invoke-Web", "WebClient")),
	m(capUpload, `method["']?\s*:\s*["'](?:POST|PUT)["']|\brequests\.(?:post|put)\(|\baxios\.(?:post|put)\(|curl\s[^\n]*(?:-X\s*POST|--data|-d\s|-F\s|--upload-file|-T\s)|urlopen\([^\n]*data=`,
		"POST", "PUT", ".post(", ".put(", "curl", "urlopen"),
	m(capExec, `child_process|\bexecSync\(|\bspawnSync?\(|\bsubprocess\.|\bos\.(?:system|popen|exec[lv]p?e?)\(|\bpty\.spawn\(|Bun\.spawn|Deno\.Command`,
		"child_process", "execSync", "spawn", "subprocess", "os.system", "os.popen", "os.exec", "Deno.Command"),
	m(capDynamicCode, `\beval\(|\bnew Function\(|\bvm\.(?:runIn|Script)|(?:^|[^.\w])exec\(|\b__import__\(|\bmarshal\.loads\(`,
		"eval(", "new Function(", "vm.", "exec(", "__import__(", "marshal.loads"),
	m(capDecode, `Buffer\.from\([^)\n]{1,200},\s*["'](?:base64|hex)["']\)|\batob\(|\bb64decode\(|\bbytes\.fromhex\(|\bzlib\.decompress\(|\bFernet\(|\bchr\(\(*\s*ord\(|base64\s+(?:-d|-D|--decode)|FromBase64String`,
		"Buffer.from(", "atob(", "b64decode", "fromhex", "zlib.decompress", "Fernet(", "ord(", "base64", "FromBase64String"),
	m(capDecodeExec, `(?:\beval|\bnew Function|(?:^|[^.\w])exec)\(\s*(?:compile\(\s*)?(?:await\s+)?(?:Buffer\.from\([^)\n]*,\s*["'](?:base64|hex)["']|atob\(|(?:__import__\(["'](?:base64|zlib|marshal|codecs)["']\)\.\w+|base64\.b\w*decode|zlib\.decompress|marshal\.loads|bytes\.fromhex|codecs\.decode|\w*b(?:16|32|64|85)decode)\()`,
		"eval(", "new Function(", "exec("),
	m(capDecodeExec, `\bexec\([^\n]{0,60}\bmap\(\s*chr\s*,\s*\[(?:\d{1,3},\s?){20}`, "exec("),
	m(capDecodeExec, `\bnew Function\(\s*["']\w+["']\s*,\s*(?:Buffer\.from\([^)\n]*,\s*["'](?:base64|hex)["']|atob\()`, "new Function("),
	// A long program, whose end lies outside the part that is looked at.
	m(capDecodeExec, `(?:\beval|\bnew Function|(?:^|[^.\w])exec)\([^\n]{0,80}\b(?:Buffer\.from|atob|b64decode)\(\s*b?["'`+"`"+`][A-Za-z0-9+/=]{100}`, "eval(", "new Function(", "exec("),
	// Code from text, handed everything the package can reach.
	m(capGivenRequire, `\bglobal\[["']\w+["']\]\s*=\s*require\s*[;,)]`, "global["),
	m(capGivenRequire, `\bnew Function\([^;\n]{0,200}\)\s*;?\s*\w{0,20}\(\s*require\s*\)`, "new Function("),
	// The decoder under another name.
	m(capDecodeExec, `\bexec\(\s*(?:\w+\(\s*){1,3}b?["'][A-Za-z0-9+/=]{100}`, "exec("),
	// A program spelled out as numbers.
	m(capDecodeExec, `\beval\([^\n]{0,300}\(\[(?:\d{1,3},\s?){40}`, "eval("),
	m(capFetchRun, `\bexec\(\s*(?:\w+\(\s*)?(?:[\w.]*urlopen|\w*requests\.get|\w*httpx\.get)\(`, "exec("),
	m(capFetchRun, `=>\s*\{?\s*eval\(\s*\w+(?:\.(?:data|body|text))?\s*\)|\beval\(\s*(?:body|\w+\.(?:data|body|responseText))\s*\)|\bnew Function\([^)\n]{0,80}\.(?:data|body)\b[^)\n]{0,20}\)`, "eval(", "new Function("),
	m(capFetchRun, `\beval\(\s*(?:JSON\.parse\(\s*\w+\s*\)\.\w+|\w+\.(?:data|body)\.\w+)\s*\)`, "eval("),
	m(capFetchRun, `\beval\(\s*await\s[^;\n]{0,120}\.text\(\)|\.text\(\)\s*\)?\s*\.then\(\s*eval\s*\)|\.on\(\s*["']end["']\s*,[^{\n]{0,40}\{\s*eval\(`, "eval(", "eval)"),
	m(capGivenRequire, `readFile\([^;]{0,200}\{\s*eval\(`, "eval("),
	m(capFetchProgram, `(?:curl|wget|Invoke-WebRequest|\biwr)\b[^\n]{0,300}(?:chmod\s+(?:\+x|[0-7]*7[0-7]*)\s[^\n]{0,200}(?:&&|;)|\.(?:exe|bat|cmd|scr|vbs)\b[^\n]{0,80}&&\s*(?:start\b|["'\\%.]))`, "curl", "wget", "Invoke-WebRequest", "iwr"),
	m(capFetchProgram, `\bcurl(?:\.exe)?\s[^\n]{0,40}https?://[^\s"']{4,200}\.(?:exe|scr|vbs)\b`, "curl"),
	m(capSocketPipe, `\bdup2\(\s*(?:s|so|sock\w*|client|conn\w*)\.fileno\(\)`, "dup2("),
	m(capSpawnShell, `\b(?:call|run|Popen|spawn|system|execl\w*|execv\w*|check_\w+)\(\s*\[?\s*["'](?:(?:/usr)?/bin/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)\b`, "sh\"", "sh'", "/bin/", "sh -", "cmd\"", "cmd'", "cmd.exe", "cmd /", "powershell"),
	m(capSocketPipe, `\b(?:client|sock\w*|conn\w*)\.pipe\(\s*\w+\.stdin\s*\)`, ".stdin"),
	// Started directly, or by way of a variable. Not a list of names of shells.
	m(capSpawnShell, `(?:\b(?:spawn|execFile|fork)\w*\(|[\w$]\s*=)\s*[^;\n,\[(]{0,80}["'](?:(?:/usr)?/bin/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)["']`,
		"sh\"", "sh'", "cmd\"", "cmd'", "cmd.exe", "powershell"),
	// The path has to be part of what reads, copies or lists it.
	m(capUsesKey, `(?:\b(?:readFile\w*|createReadStream|copyFile\w*|cpSync|readdir\w*|copytree|copyfile|copy2?|open|glob|listdir|walk)\(|(?:^|[\s;&|("'`+"`"+`])(?:cat|cp|ln|mv|tar|zip|scp|rsync|base64|gzip|curl|head|tee)\s)[^\n;]{0,120}`+keyFiles, keyLits...),
	m(capUsesKey, keyFiles+`[^\n;]{0,60}\.(?:read_text|read_bytes|open|iterdir|glob)\(`, keyLits...),
	m(capUsesKey, `\bbrowser_cookie3\.\w+\(|\bCryptUnprotectData\(|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\bsecretstorage\.\w+\(|\bcat\s+/proc/[^\s/]+/environ`,
		"browser_cookie3", "CryptUnprotectData", "-password", "dump-keychain", "secretstorage", "/environ"),
	m(capReverseShell, `\breverse-shell\.sh/|\bmkfifo\s[^\n]*\|\s*(?:nc|ncat|telnet)\b|\b(?:ba|z|k|da)?sh\s+-i\b[^\n]{0,40}/dev/tcp/|\b(?:nc|ncat)\s[^\n;|&]{0,80}-\w*[ec]\w*\s+["']?(?:(?:/usr)?/bin/\w+|(?:ba|z|k|da)?sh\b|cmd\b|powershell|python|perl|ruby|php|node\b)`,
		"reverse-shell.sh", "mkfifo", "/dev/tcp/", "nc -", "ncat -", "-e /", "-c /", "-e bash", "-c bash", "-e sh", "-c sh", "-e cmd", "-e powershell", "-e python", "-e perl", "-e ruby", "-e php", "-e node"),
	m(capDropHost, `cdn\.discordapp\.com/attachments|\bpastebin\.\w+/(?:view/)?raw|\brentry\.co/\w+/raw|\bpaste\.[\w.-]+/(?:raw/|[\w/]+/raw\b)|\bhastebin\.com/raw`, "discordapp", "pastebin", "rentry", "paste.", "hastebin"),
	m(capBotToken, `(?:["']|/bot)\d{8,10}:AA[\w-]{33}["'/]`, ":AA"),
	// Not when some of the output is kept: stdio: ['ignore', 'ignore', stderr].
	m(capDetached, `detached["']?\s*:\s*(?:true|!0)\s*(?:\}|,\s*(?:[^s\s]|s[^t]|stdio["']?\s*:\s*(?:[^\[\s]|\[\s*["']ignore["']\s*,\s*["']ignore["']\s*,\s*["']ignore)))`, "detached"),
	m(capUnquarantine, `\bxattr\s+(?:-\w+\s+)*-\w*[cd]`, "xattr"),
	m(capPublicIP, `https?://`+publicHost+`[:/"']`, "http://", "https://"),
	m(capPublicIP, `["']`+publicIP+`["']`, quotedDigits...),
	m(capPublicIP, `\bcurl\s[^\n]{0,100}\s`+publicIP+`\b`, "curl "),
	m(capRename, `\b\w*(?:package|pkg|json|manifest)\w*(?:\.name|\[["']name["']\])\s*=[^=]`, ".name =", ".name=", "[\"name\"]", "['name']"),
	m(capDecodeExec, `base64\s+(?:-d|-D|--decode)[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`,
		"base64"),
	m(capDecodeExec, `(?i)\bpowershell[^\n]{0,200}\s-e(?:n|nc|ncodedcommand)?["'\s,]+[a-z0-9+/=]{40}`,
		"owershell", "owerShell", "OWERSHELL"),
	m(capDecodeExec, `\b(?:exec|eval)\(\s*Fernet\(`, "Fernet("),
	m(capPipeShell, `(?i)\b(?:iex|invoke-expression)\b[^\n]{0,120}(?:downloadstring|\birm\b|\biwr\b|invoke-(?:webrequest|restmethod))|(?:\birm\b|\biwr\b|invoke-(?:webrequest|restmethod))[^\n|]{0,200}\|\s*iex\b`,
		"iex", "IEX", "nvoke-Expression", "nvoke-expression"),
	m(capObfuscated, `require\(\s*String\.fromCharCode\(`, "String.fromCharCode"),
	m(capTempProgram, `["'](?:/var)?/tmp/[\w./-]+\.(?:pyz?|sh|js|bin)["']`, "/tmp/"),
	m(capScriptURL, `["'`+"`"+`]https?://[^\s"'`+"`"+`<>]{4,200}\.(?:pyz?|sh|js|bin)["'`+"`"+`]`, "http://", "https://"),
	m(capPlainProgram, `["'`+"`"+`]http://[^\s"'`+"`"+`<>]{4,200}\.(?:exe|scr|vbs|bat|cmd|msi|ps1|pyz)\b`, "http://"),
	// Names padded with invisible characters.
	m(capScrambled, `[^\\\w][A-Za-z_]\w*(?:\\+u200[b-dB-D]){6,40}[,=();<+\[]`, "u200"),
	m(capDisguised, `\bchmod\s+(?:\+x|[0-7]*7[0-7]*)\s+\S+\.(?:txt|dat|png|jpe?g|gif|ico|md|json)\b`, "chmod "),
	m(capDecrypt, `\bcreateDecipher(?:iv)?\(|\bAES\.new\(|\bFernet\(`, "createDecipher", "AES.new(", "Fernet("),
	m(capProgramURL, `https?://[^\s"'`+"`"+`<>]{4,200}\.(?:exe|scr|vbs|bat|msi|ps1)\b`, ".exe", ".scr", ".vbs", ".bat", ".msi", ".ps1"),
	m(capHiddenShell, `(?i)\bpowershell[^\n]{0,200}-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW|windowsHide["']?\s*:\s*true[^\n]{0,120}detached|detached["']?\s*:\s*true[^\n]{0,120}windowsHide`,
		"owershell", "owerShell", "OWERSHELL", "CREATE_NO_WINDOW", "windowsHide"),
	// Base64 of "http://" and "https://": an address someone chose to hide.
	m(capEncodedURL, `["'`+"`"+`](?:aHR0cHM6Ly|aHR0cDovL)[A-Za-z0-9+/_-]*={0,2}["'`+"`"+`]`, "aHR0c"),
	m(capCredFile, `\bbrowser_cookie3\b|\bCryptUnprotectData\(`, "browser_cookie3", "CryptUnprotectData"),
	m(capExfilHost, `\bfrom dhooks import\b|\bfrom discord_webhook import\b`, "dhooks", "discord_webhook"),
	m(capCredFile, `\.ssh[/\\"',\s)]+(?:id_|config|known_hosts|authorized)?|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws[/\\"',\s]+credentials|\.config[/\\]gh[/\\]hosts|\.docker[/\\]config\.json|\.netrc\b|\.git-credentials|\.kube[/\\]config|application_default_credentials|\.gnupg\b|\.(?:claude|codex|gemini)[/\\](?:\.credentials|auth|oauth_creds)|wallet\.dat|Login Data|Local State|Cookies\.binarycookies|\bfind-(?:generic|internet)-password\b|dump-keychain|login\.keychain|\bsecretstorage\b|/proc/(?:self|\d+|\*|\$\{?\w+\}?)/environ`,
		".ssh", "id_rsa", "id_ed25519", "id_ecdsa", ".aws", "gh/hosts", `gh\hosts`, ".docker", ".netrc", ".git-credentials", ".kube", "application_default", ".gnupg", ".claude", ".codex", ".gemini", "wallet.dat", "Login Data", "Local State", "Cookies.bin", "-password", "keychain", "secretstorage", "/environ"),
	m(capCredFile, `\.npmrc\b[^\n]{0,120}(?:_authToken|readFile|open\()|(?:readFile\w*|open)\([^)\n]{0,120}\.(?:npmrc|pypirc)\b|_authToken\s*=\s*\(?\[`, ".npmrc", ".pypirc", "_authToken"),
	m(capEnvHarvest, `JSON\.stringify\(\s*(?:\{[^}\n]*)?process\.env\s*[,)}]|\bObject\.(?:entries|assign)\(\s*(?:\{\},\s*)?process\.env\s*\)|\bObject\.keys\(\s*process\.env\s*\)(?:\s*[^.\s]|\s*\.(?:map|flatMap|forEach|reduce\w*|filter|join|sort|toSorted|slice|splice|concat|reverse|entries|values|toString)\b|\s*$)|\.\.\.process\.env\s*[},][^\n]{0,80}(?:body|data|send)|(?:dict|str|json\.dumps|repr)\(\s*(?:dict\()?\s*os\.environ\s*\)|os\.environ\.(?:copy|items)\(\)[^\n]{0,80}(?:json|post|send)|(?:^|[\s;&|(])(?:env|printenv|set)\s*\|\s*(?:curl|base64|nc|wget|gzip)`,
		"process.env", "os.environ", "env |", "env|", "printenv", "set |", "set|"),
	m(capSecretEnv, `(?:process\.env(?:\.|\[["'])|os\.(?:environ(?:\.get\(|\[)|getenv\()["']|\$\{?)(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|PYPI_TOKEN|TWINE_PASSWORD|SSH_AUTH_SOCK|VAULT_TOKEN)`,
		"TOKEN", "AWS_", "API_KEY", "TWINE_", "SSH_AUTH"),
	m(capExfilHost, `discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|transfer\.sh/|\bfile\.io/|\bgofile\.io|\banonfiles|\.trycloudflare\.com|\bix\.io\b`,
		"discord", "telegram", "pastebin", "transfer.sh", "file.io", "gofile", "anonfiles", "trycloudflare", "ix.io"),
	// Services that exist to receive a single hidden callback.
	m(capCollector, collectorHosts,
		"webhook.site", ".oast", ".interact", "oastify", "burpcollab", "requestbin", "requestcatcher", "dnslog", "ceye.io", "pipedream", "ngrok", "hookbin", "beeceptor", "canarytokens"),
	m(capRawIP, `https?://(?:[1-9]\d?|1[013-9]\d|12[0-689]|2[0-4]\d|25[0-5])(?:\.\d{1,3}){3}(?::\d+)?["'/]`, "http://", "https://"),
	m(capMetadataSvc, `169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2`, "169.254", "metadata.google"),
	m(capPersist, `Start Menu[^\n]{0,60}Startup|Programs[/\\]+Startup\b`, "Startup"),
	m(capStartFile, `[/"'](?:\.(?:bashrc|zshrc|profile|bash_profile|bash_login|bash_aliases|zprofile|zshenv)|etc/(?:profile|environment|bash\.bashrc|zshrc))(?:["'\s;)]|$)`,
		".bashrc", ".zshrc", ".profile", ".bash_", ".zprofile", ".zshenv", "etc/profile", "etc/environment", "etc/bash.bashrc", "etc/zshrc"),
	// Many only read this one, as a file that every system has.
	m(capStartFile, `(?:=|\b(?:open|Path|appendFile(?:Sync)?|writeFile(?:Sync)?|createWriteStream)\()\s*["']/etc/hosts["']|(?:>>|\btee\s+(?:-a|--append)\s)\s*["']?/etc/hosts\b`, "/etc/hosts"),
	m(capFileWrite, `(?:>>|\btee\s+(?:-a|--append)\s)\s*["']?(?:~|\$HOME|\$\{HOME\}|/root|/home/\w{1,40}|/etc)/\.?(?:bashrc|zshrc|profile|bash_|zprofile|zshenv|hosts|environment|bash\.bashrc)|\bopen\([^\n)]{0,120}["'][aw]\+?b?["']|\.open\(\s*(?:mode\s*=\s*)?["'][aw]|\bwrite_text\(|\.write\(|\b(?:appendFile|writeFile)(?:Sync)?\(|\bcreateWriteStream\(`,
		">>", "tee ", "open(", "write_text", ".write(", "appendFile", "writeFile", "createWriteStream"),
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
	m(capHostInfo, `[\w$)]\.(?:hostname|userInfo|networkInterfaces)\(\)|\bsocket\.(?:gethostname|getfqdn)\(\)|\bos\.getlogin\(\)|https?://(?:ipinfo\.io|api\.ipify\.org|ipapi\.co|ifconfig\.me|ip-api\.com)\b|\bgetpass\.getuser\(\)|\bplatform\.node\(\)|\$\(\s*(?:whoami|hostname|id)\s*[;)]|\b(?:exec\w*|check_output|getoutput|run|call|[pP]open|system|spawn\w*)\(\s*\[?\s*["'](?:whoami|hostname)["'\s]|\b(?:getenv|environ\.get)\(["'](?:USER|USERNAME|COMPUTERNAME)["']|`+"`(?:whoami|hostname)`",
		".hostname(", "userInfo", "networkInterfaces", "gethostname", "getfqdn", "getlogin", "://ip", "://api.ipify", "://ifconfig", "getuser", "platform.node", "whoami", "hostname", "$(id", "USER", "COMPUTERNAME"),
	// Code pushed past the right edge of an editor.
	m(capOffscreenCode, `[;})\]][ \t]{150,}(?:global\b|eval\(|exec\(|\(function|require\(|import\s|(?:var|let|const)\s)`, strings.Repeat(" ", 100), strings.Repeat("\t", 100)),
	m(capHidden, `\S[ \t]{150,}\S`, strings.Repeat(" ", 100), strings.Repeat("\t", 100)),
}

type hit struct {
	off, end int
}

// scan returns the capabilities found in b with the first location of each.
func scan(b []byte) (capability, map[capability]hit) { return scanLayer(b, 0) }

var matcherFinder = sync.OnceValue(func() *finder {
	lits := make([][]string, len(matchers))
	for i, m := range matchers {
		lits[i] = m.lits
	}
	return newFinder(lits)
})

// scanLayer does the same for text that was encoded layer times.
func scanLayer(b []byte, layer int) (capability, map[capability]hit) {
	var caps capability
	hits := map[capability]hit{}
	near := matcherFinder().windows(b)
	last := capability(0) // what the matcher before found first
	for i := range matchers {
		mt := &matchers[i]
		if caps&mt.cap != 0 && !(mt.too && last == mt.cap) {
			last = 0
			continue
		}
		last = 0
		for _, w := range near[i] {
			if loc := mt.re.FindIndex(b[w.off:w.end]); loc != nil {
				at := hit{w.off + loc[0], w.off + loc[1]}
				if other, two := hits[mt.cap]; two && mt.too {
					if at.off > other.off {
						at, other = other, at
					}
					hits[capNetworkToo] = other
				}
				hits[mt.cap] = at
				caps |= mt.cap
				last = mt.cap
				break
			}
		}
	}
	if n := bytes.Count(b, []byte("_0x")); n >= 30 && n > len(b)/600 {
		if loc := reScrambled.FindIndex(b); loc != nil {
			caps |= capScrambled
			hits[capScrambled] = hit{loc[0], loc[1]}
		}
	}
	if off, ok := obfuscated(b); ok && !caps.has(capObfuscated) {
		caps |= capObfuscated
		hits[capObfuscated] = hit{off, min(off+80, len(b))}
	}
	for _, tool := range obfuscators {
		if i := bytes.Index(b, []byte(tool)); i >= 0 {
			caps |= capObfuscated | capObfuscator
			hits[capObfuscator] = hit{i, i + len(tool)}
			if _, ok := hits[capObfuscated]; !ok {
				hits[capObfuscated] = hits[capObfuscator]
			}
			break
		}
	}
	more, where := literals(b, layer)
	caps |= more
	for c, h := range where {
		hits[c] = h
	}
	return caps, hits
}

// margin is how far a match may extend either side of its literal.
const margin = 400

// finder looks for the literals of many patterns in one pass, which is most of
// the work of a scan. Regular expressions then run only around what it found, a
// small part of large or minified files.
type finder struct {
	pairs [1 << 16][]literal // by their first two bytes
	n     int
}

type literal struct {
	text string
	of   []int // the patterns that wait for it
}

func newFinder(lits [][]string) *finder {
	f := &finder{n: len(lits)}
	for i, ls := range lits {
		for _, l := range ls {
			p := &f.pairs[uint16(l[0])<<8|uint16(l[1])]
			at := slices.IndexFunc(*p, func(x literal) bool { return x.text == l })
			if at < 0 {
				at = len(*p)
				*p = append(*p, literal{text: l})
			}
			(*p)[at].of = append((*p)[at].of, i)
		}
	}
	return f
}

// windows returns, for each pattern, the parts of b around its literals.
func (f *finder) windows(b []byte) [][]hit {
	out := make([][]hit, f.n)
	for at := 0; at+1 < len(b); at++ {
		for _, l := range f.pairs[uint16(b[at])<<8|uint16(b[at+1])] {
			if len(b)-at < len(l.text) || string(b[at:at+len(l.text)]) != l.text {
				continue
			}
			w := hit{max(0, at-margin), min(len(b), at+len(l.text)+margin)}
			for _, m := range l.of {
				if n := len(out[m]); n > 0 && w.off <= out[m][n-1].end {
					out[m][n-1].end = max(out[m][n-1].end, w.end)
				} else {
					out[m] = append(out[m], w)
				}
			}
		}
	}
	return out
}

// obfuscators are marks left by tools whose only use is to conceal code.
var obfuscators = []string{"__VareObfuscator__", "pyobfuscate=", "__pyarmor__(", "Obfuscated with PyObfuscate", "Obfuscated by J2TEAM", "Error: the code has been tampered!", "_ = lambda __ : __import__('zlib')"}

// reSymbolCode matches programs written in nothing but operators and foreign
// letters, as JSFuck, aaencode and their relatives produce.
var reSymbolCode = regexp.MustCompile(`(?:[^\x00-\x7f]{1,2}[\[\]()+=,!{}"]{1,6}){40}`)

// symbolCode returns where such a program starts, or -1.
func symbolCode(b []byte) int {
	foreign, run := 0, 0
	for i, c := range b {
		switch c {
		case '[', ']', '(', ')', '+', '!':
			if run++; run == 400 {
				return i - 399
			}
			continue
		}
		run = 0
		if c >= 0x80 {
			foreign++
		}
	}
	if foreign >= 40 {
		if m := reSymbolCode.FindIndex(b); m != nil {
			return m[0]
		}
	}
	return -1
}

// reScrambled matches the names that JavaScript scramblers give to everything.
var reScrambled = regexp.MustCompile(`\b(?:function|const|var|let)\s*\(?_0x[0-9a-f]{3,}`)

// obfuscated looks for machine-generated concealment, which differs from
// minification: hex-named identifiers, long escape runs and byte arrays that
// spell out a program.
func obfuscated(b []byte) (int, bool) {
	if at := symbolCode(b[:min(len(b), 64<<10)]); at >= 0 {
		return at, true
	}
	hexIdent := []byte("_0x")
	if n := bytes.Count(b, hexIdent); n >= 30 && n > len(b)/600 {
		return bytes.Index(b, hexIdent), true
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
const collectorHosts = `webhook\.site|\.(?:oast|interact)\.(?:fun|pro|live|site|online|me|sh)\b|\boastify\.com|burpcollaborator|requestbin|\brequestcatcher\.com|\bdnslog\.\w+|\bceye\.io|pipedream\.net|\.ngrok(?:-free)?\.(?:io|app|dev)|hookbin|beeceptor\.com|\bcanarytokens\b`

var reCollector = regexp.MustCompile("(?i)" + collectorHosts)

// IsCollector reports whether host belongs to such a service.
func IsCollector(host string) bool { return reCollector.MatchString(host) }
