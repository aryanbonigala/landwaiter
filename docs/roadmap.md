# Roadmap

In order of expected value. "Now" is what already works, "next" is not built yet. If you want to work on one of these, open an issue first.

1. **Observe automatically.** Now: `landwaiter observe` runs one item when you ask. Next: offer it for every item that needs review, provide the tools and platforms that payloads look for (Bun, Windows), and serve decoy payloads to see what is run.
2. **Watch what is already installed.** Now: past downloads are looked up again daily. Next: say which projects are affected.
3. **Better static detection.** Now: rules based on which capabilities appear close together. Next: follow data through JavaScript and Python, and an optional sandboxed GuardDog or YARA-X engine.
4. **Release differences.** Next: compare a new version with the last approved one. Most account takeovers would show up there.
5. **Provenance.** Next: check npm and PyPI attestations.
6. **Typosquatting.** Next: compare names with download statistics.
7. **More integrations.** Now: Claude Code and Codex. Next: Cursor, Gemini CLI, OpenCode, and Claude Code's own sandbox.
8. **More formats.** Next: xz and zstd archives, VS Code extensions, model files and pickles, container images.
9. **Stronger isolation.** Now: Docker. Next: tested gVisor support, a microVM backend, and Windows.

An optional model-written explanation of a report may come later. It will not take part in decisions.
