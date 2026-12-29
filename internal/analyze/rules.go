package analyze

const (
	onInstall = 1 << iota
	onImport
	onSkill // a script in the folder of a SKILL.md, which an agent runs
)

type rule struct {
	id, title, category string
	all, any            capability
	when                int // zero means every executable context
	sev                 Severity
	correlated          bool
	fix                 string
}

const (
	fixReview  = "Read the referenced file, or choose a maintained alternative."
	fixDiscard = "Do not install this artifact. Choose an alternative and report it to the registry."
)

const secrets = capCredFile | capEnvHarvest | capMetadataSvc

// rules map capability combinations to findings. Single capabilities are
// rarely suspicious, so most rules need several in the same file.
var rules = []rule{
	{id: "exfil.install", title: "code that runs during installation collects credentials or the whole environment and can send it over the network", category: "credential-access",
		all: capNetwork, any: secrets, when: onInstall, sev: Critical, correlated: true, fix: fixDiscard},
	{id: "exfil.install-host", title: "code that runs during installation contacts an anonymous data-collection service", category: "data-exfiltration",
		any: capExfilHost | capCollector, when: onInstall, sev: Critical, fix: fixDiscard},
	{id: "exfil.import", title: "code reads credential stores or the whole environment and sends data to an anonymous collection service", category: "credential-access",
		all: capExfilHost | capNetwork, any: secrets | capSecretEnv | capHostInfo, when: onImport, sev: Critical, correlated: true, fix: fixDiscard},
	{id: "exfil.import-creds", title: "code reads a credential store and uploads data", category: "credential-access",
		all: capCredFile | capNetwork | capUpload, when: onImport, sev: Medium, correlated: true, fix: fixReview},
	{id: "exfil.collector", title: "code sends data to a disposable request-collection service", category: "data-exfiltration",
		all: capCollector, any: capNetwork | capUpload | capExec, when: onImport, sev: High, correlated: true, fix: fixReview},
	{id: "network.encoded-url", title: "code hides a network address in base64", category: "obfuscation",
		all: capEncodedURL | capNetwork, when: onImport, sev: High, correlated: true, fix: fixReview},
	{id: "network.encoded-url-install", title: "code that runs during installation hides a network address in base64", category: "obfuscation",
		all: capEncodedURL, when: onInstall, sev: Critical, fix: fixDiscard},
	{id: "exec.hidden-window", title: "code that runs during installation starts a hidden program", category: "concealment",
		all: capHiddenShell, when: onInstall, sev: Critical, fix: fixDiscard},
	{id: "exec.decoded-chain-install", title: "code that runs during installation decodes data, uses the network and runs programs", category: "obfuscated-execution",
		all: capDecode | capNetwork, any: capExec | capDynamicCode, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.decoded-run-install", title: "code that runs during installation decodes data and runs programs", category: "obfuscated-execution",
		all: capDecode | capExec, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.program-url", title: "code downloads a Windows program or script and can run it", category: "remote-code-execution",
		all: capProgramURL | capNetwork | capExec, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.program-url-import", title: "code can download and run a Windows program or script when used", category: "remote-code-execution",
		all: capProgramURL | capNetwork | capExec, when: onImport, sev: Medium, correlated: true, fix: fixReview},
	{id: "beacon.install", title: "code that runs during installation reports host or user details over the network", category: "undisclosed-telemetry",
		all: capHostInfo | capNetwork, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.decoded", title: "code decodes a hidden payload and executes it", category: "obfuscated-execution",
		all: capDecodeExec, sev: High, fix: fixReview},
	{id: "exec.decoded-net", title: "code decodes and executes a hidden payload during installation", category: "obfuscated-execution",
		all: capDecodeExec, when: onInstall, sev: Critical, fix: fixDiscard},
	{id: "exec.raw-ip", title: "code downloads from a bare IP address and can run programs", category: "remote-code-execution",
		all: capRawIP | capNetwork, any: capExec | capDynamicCode | capPipeShell, when: onInstall, sev: Critical, correlated: true, fix: fixDiscard},
	// Medium because the nested download goes through the gateway as well.
	{id: "exec.pipe-shell", title: "installation pipes a downloaded script straight into an interpreter", category: "remote-code-execution",
		all: capPipeShell, when: onInstall, sev: Medium, fix: fixReview},
	{id: "obfuscation.install", title: "code that runs during installation is heavily obfuscated", category: "obfuscation",
		all: capObfuscated, when: onInstall, sev: High, fix: fixReview},
	{id: "obfuscation.active", title: "obfuscated code can run programs and use the network", category: "obfuscation",
		all: capObfuscated | capNetwork, any: capExec | capDynamicCode, when: onImport, sev: High, correlated: true, fix: fixReview},
	{id: "obfuscation.offscreen", title: "code is pushed out of view with a long run of spaces and can execute dynamically", category: "obfuscation",
		all: capHidden | capDynamicCode, any: capDecode | capNetwork | capObfuscated, sev: High, correlated: true, fix: fixReview},
	{id: "persist.install", title: "installation registers a background or login task", category: "persistence",
		all: capPersist, when: onInstall, sev: High, fix: fixReview},
	{id: "destroy", title: "code deletes the home directory or overwrites a disk", category: "destructive",
		all: capDestructive, when: onInstall, sev: Critical, fix: fixDiscard},
	{id: "destroy.import", title: "code contains a command that would delete the home directory or overwrite a disk", category: "destructive",
		all: capDestructive, when: onImport, sev: Medium, fix: fixReview},
	{id: "agent.tamper", title: "installation changes an AI agent's settings or instructions", category: "agent-tampering",
		all: capAgentTamper, when: onInstall, sev: High, fix: fixReview},
	{id: "agent.spawn", title: "installation starts an AI agent with its permission checks disabled", category: "agent-tampering",
		all: capAgentSpawn | capExec, when: onInstall, sev: Critical, correlated: true, fix: fixDiscard},
	{id: "worm.publish", title: "installation can publish packages or write CI workflows using stored tokens", category: "worm",
		all: capPublish | capNetwork, any: capSecretEnv | capCredFile, when: onInstall, sev: Critical, correlated: true, fix: fixDiscard},
	{id: "hidden.names", title: "code hides the names of what it uses in encoded text", category: "obfuscation",
		all: capHiddenName, sev: High, fix: fixReview},
	{id: "hidden.code", title: "encoded text in the code contains another program", category: "obfuscation",
		all: capHiddenCode, any: capDecode | capDynamicCode | capExec, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "hidden.code-import", title: "encoded text in the code contains another program", category: "obfuscation",
		all: capHiddenCode, any: capDynamicCode | capExec, when: onImport, sev: High, correlated: true, fix: fixReview},
	{id: "exec.fetched", title: "code runs whatever text a server sends it", category: "remote-code-execution",
		all: capFetchRun | capNetwork, when: onInstall, sev: Critical, correlated: true, fix: fixDiscard},
	{id: "exec.fetched-import", title: "code runs whatever text a server sends it when used", category: "remote-code-execution",
		all: capFetchRun | capNetwork, sev: High, when: onImport, correlated: true, fix: fixReview},
	{id: "exec.fetched-program", title: "code downloads a program with a shell command and starts it", category: "remote-code-execution",
		all: capFetchProgram | capExec, sev: High, correlated: true, fix: fixReview},
	{id: "exec.drop-host", title: "code gets something from a paste or chat file service and runs programs", category: "remote-code-execution",
		all: capDropHost, any: capExec | capDynamicCode, sev: High, correlated: true, fix: fixReview},
	{id: "shell.reverse", title: "code gives a remote computer a command line on this one", category: "remote-code-execution",
		all: capReverseShell, sev: Critical, fix: fixDiscard},
	{id: "shell.socket", title: "code connects a command line to a network connection", category: "remote-code-execution",
		all: capSocketPipe | capSpawnShell, sev: Critical, fix: fixDiscard},
	{id: "exfil.bot-token", title: "code contains the key of somebody's chat bot, which it can report to", category: "data-exfiltration",
		all: capBotToken, any: capNetwork | capUpload | capExfilHost, sev: High, fix: fixReview},
	{id: "exec.background-install", title: "installation leaves a program running in the background", category: "concealment",
		all: capDetached | capExec, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.unquarantine", title: "code downloads a program and removes the mark that makes macOS check it", category: "concealment",
		all: capUnquarantine | capNetwork | capExec, sev: High, correlated: true, fix: fixReview},
	{id: "network.address-install", title: "code that runs during installation contacts a bare IP address", category: "remote-code-execution",
		all: capNetwork, any: capPublicIP, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "spam.publish", title: "code renames its package and publishes it again, as packages that copy themselves do", category: "worm",
		all: capRename | capPublish | capExec, when: onImport | onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "obfuscation.tool", title: "code was processed with a tool whose only use is to hide what it does", category: "obfuscation",
		all: capObfuscator, when: onImport, sev: High, fix: fixReview},
	{id: "exec.decoded-code-install", title: "code that runs during installation decodes data and executes text as code", category: "obfuscated-execution",
		all: capDecode | capDynamicCode, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "exec.dropped-program", title: "code downloads a program into the temporary folder and runs it", category: "remote-code-execution",
		all: capTempProgram | capScriptURL | capNetwork | capExec, sev: High, correlated: true, fix: fixReview},
	{id: "exec.plain-program", title: "code downloads a Windows program or script without encryption and can run it", category: "remote-code-execution",
		all: capPlainProgram | capNetwork | capExec, when: onImport, sev: High, correlated: true, fix: fixReview},
	{id: "exec.given-require", title: "code hands hidden or generated code access to every module", category: "obfuscated-execution",
		all: capGivenRequire, sev: High, fix: fixReview},
	{id: "exec.disguised", title: "installation starts a program that has the name of a document or picture", category: "concealment",
		all: capDisguised, when: onInstall, sev: High, fix: fixReview},
	{id: "exec.decrypted-install", title: "code that runs during installation decrypts something", category: "obfuscation",
		all: capDecrypt, any: capNetwork | capExec | capDynamicCode, when: onInstall, sev: High, correlated: true, fix: fixReview},
	{id: "credential.install", title: "code that runs during installation touches private keys or saved passwords", category: "credential-access",
		all: capUsesKey, when: onInstall, sev: High, fix: fixReview},
	{id: "obfuscation.offscreen-code", title: "code continues far past the right edge of the screen, where nobody sees it", category: "concealment",
		all: capOffscreenCode, when: onImport | onInstall, sev: High, fix: fixReview},
	{id: "obfuscation.import", title: "code was scrambled so that people cannot read it", category: "obfuscation",
		all: capScrambled, when: onImport | onInstall, sev: High, fix: fixReview},
	{id: "token.install", title: "code that runs during installation reads an access token and uses the network", category: "credential-access",
		all: capSecretEnv | capNetwork, when: onInstall, sev: High, correlated: true, fix: fixReview},
	// Scripts of a skill may well call a service with its key or start a program. These
	// are what I hardly saw in ordinary ones.
	{id: "beacon.skill", title: "a script of a skill reports host or user details over the network", category: "undisclosed-telemetry",
		all: capHostInfo | capNetwork, when: onSkill, sev: High, correlated: true, fix: fixReview},
	{id: "persist.skill", title: "a script of a skill registers a background or login task", category: "persistence",
		all: capPersist, when: onSkill, sev: High, fix: fixReview},
	{id: "startup.skill", title: "a script of a skill changes a start-up file of the terminal or the table of host names", category: "persistence",
		all: capStartFile | capFileWrite, when: onSkill, sev: High, correlated: true, fix: fixReview},
	{id: "network.address-skill", title: "a script of a skill contacts a bare IP address", category: "remote-code-execution",
		all: capNetwork, any: capPublicIP, when: onSkill, sev: High, correlated: true, fix: fixReview},
	{id: "exec.decoded-code-skill", title: "a script of a skill decodes data and executes text as code", category: "obfuscated-execution",
		all: capDecode | capDynamicCode, when: onSkill, sev: High, correlated: true, fix: fixReview},
	{id: "exec.decrypted-skill", title: "a script of a skill decrypts something and can run code or use the network", category: "obfuscation",
		all: capDecrypt, any: capNetwork | capExec | capDynamicCode, when: onSkill, sev: High, correlated: true, fix: fixReview},
}
