# Roadmap

In order of expected value. Nothing here exists yet.

1. **Watch what is already installed.** In managed mode the gateway rechecks past downloads daily. Next: say which projects are affected.
2. **Observe automatically.** `landwaiter observe` runs one item when you ask. Next: run it for every item that needs review, provide the tools and platforms that payloads look for (Bun, Windows), and serve decoy payloads to see what is run.
3. **Better static detection.** Data flow for JavaScript and Python in place of proximity, and an optional sandboxed GuardDog or YARA-X engine.
4. **Release differences.** Compare a new version with the last approved one, which is how most account takeovers show up.
5. **Provenance.** npm and PyPI attestations, and Sigstore.
6. **Typosquatting** against download statistics.
7. **More integrations.** Live-tested Codex hooks, Cursor, Gemini CLI, OpenCode, and Claude Code's own sandbox.
8. **More formats.** xz and zstd archives, VS Code extensions, model files and pickles, container images.
9. **Stronger isolation.** Tested gVisor support and a microVM backend. Windows.

An optional model-written explanation of a report may come later. It will not take part in decisions.
