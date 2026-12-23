# Prior art

Checked in December 2026 from each project's own documentation, and from source where noted. Corrections are welcome.

| Project | What it does well | What it does not cover, as documented |
|---|---|---|
| [Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) | Mature proxy for npm and Python managers, malware list, minimum package age | Git, scripts, agent configuration |
| [Socket Firewall Free](https://github.com/SocketDev/sfw-free) | Proxy for npm, Python and cargo with Socket's intelligence | Git, scripts. PolyForm Shield licence |
| [Datadog Supply-Chain Firewall](https://github.com/DataDog/supply-chain-firewall) | npm and PyPI, OSV and Datadog data | Package contents, git clones, scripts |
| [Prismor](https://github.com/PrismorSec/prismor) | Broad control of agent tool calls for many agents, OS sandbox, egress lists | Artifact contents: its install check scores registry metadata, and blocks git and tarball sources outright (read in source) |
| [AgentGuard](https://github.com/momenbasel/AgentGuard) | Hook for many package managers, typosquat checks | Works from the command and metadata |
| [nlip-depsguard](https://arxiv.org/abs/2612.23238) | Whole PyPI dependency tree before install, careful evaluation | Other ecosystems, installs inside scripts |
| [tidewaiter](https://github.com/travisjeffery/tidewaiter) | Self-hosted registry proxy for teams: npm, PyPI, Maven, Go | Git, scripts, agents |
| [Lockward](https://github.com/Breaktroughf1/lockward) | Pins skills, MCP servers and hooks, and detects changes | Deciding whether something is malicious |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector), [Cisco Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner), [Snyk Agent Scan](https://github.com/snyk/agent-scan) | Deeper analysis of skills and MCP servers than ours | Interception: you run them |
| [GuardDog](https://github.com/DataDog/guarddog) | More detection rules than ours, for more ecosystems | Interception |
| [Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) | Strong, light OS sandbox | Inspecting what is downloaded |

**What we found missing** was one gateway that covers packages, git repositories and scripts together, judges contents, releases only the bytes it judged, and works the same way under a hook and inside a container. If you only need npm and Python in your own terminal, Safe Chain is more mature.

The name of this project is close to tidewaiter's by coincidence of history: both were customs officers. The projects are unrelated.

## Choices

- **OSV** is used directly. It is open, needs no account and includes OpenSSF's malicious-packages data.
- **GuardDog, YARA-X, Semgrep:** good candidates for an optional, sandboxed second engine. Not included yet, to keep the code that parses hostile input small.
- **Syft, Grype, Trivy, ClamAV:** they answer different questions (inventory, vulnerabilities, known files), and add large dependencies.
- **Open Policy Agent:** our policy is seven fields. A policy language would be harder to audit than the function it replaced.
- **gVisor, Firecracker:** gVisor can be chosen as the container runtime. A microVM backend is on the roadmap.

Guidance used: [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/top-10-for-agentic-applications-2026/), mainly ASI04, agentic supply chain.
