package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// initAgent prepares Codex, which needs a hooks file and an environment table.
// Existing configuration is never rewritten.
func initAgent(h string, args []string) error {
	if len(args) == 0 || args[0] != "codex" {
		return errors.New("usage: landwaiter init codex [--write]\nClaude Code uses the plugin instead: see docs/install.md")
	}
	dir := os.Getenv("CODEX_HOME")
	if dir == "" {
		u, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir = filepath.Join(u, ".codex")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	env, err := localEnv(h, "")
	if err != nil {
		return err
	}
	cmd := strconv.Quote(shellQuote(self) + " hook codex")
	entry := func(matcher string, timeout int) string {
		m := ""
		if matcher != "" {
			m = `"matcher": "` + matcher + `", `
		}
		return fmt.Sprintf(`[{%s"hooks": [{"type": "command", "command": %s, "timeout": %d}]}]`, m, cmd, timeout)
	}
	hooks := fmt.Sprintf("{\n  \"hooks\": {\n    \"SessionStart\": %s,\n    \"PreToolUse\": %s,\n    \"PostToolUse\": %s\n  }\n}\n",
		entry("", 30), entry("Bash|apply_patch", 30), entry("Bash", 30))
	var t strings.Builder
	t.WriteString("\n# Added by landwaiter: route shell downloads through the inspecting gateway.\n[shell_environment_policy.set]\n")
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		fmt.Fprintf(&t, "%s = %s\n", k, strconv.Quote(v))
	}
	hooksPath, confPath := filepath.Join(dir, "hooks.json"), filepath.Join(dir, "config.toml")
	if len(args) < 2 || args[1] != "--write" {
		fmt.Printf("# %s\n%s\n# append to %s\n%s\n# Run again with --write to apply.\n", hooksPath, hooks, confPath, t.String())
		return nil
	}
	conf, err := os.ReadFile(confPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := os.Stat(hooksPath); err == nil {
		return fmt.Errorf("%s already exists; merge the output of \"landwaiter init codex\" by hand", hooksPath)
	}
	if strings.Contains(string(conf), "shell_environment_policy") {
		return fmt.Errorf("%s already sets shell_environment_policy; merge the output of \"landwaiter init codex\" by hand", confPath)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(hooksPath, []byte(hooks), 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(confPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(t.String())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		fmt.Printf("Wrote %s and %s.\nStart codex, run /hooks, and trust the landwaiter hooks. They do nothing until you do.\n"+
			"Codex's sandbox blocks the network by default. To let it install packages, also set in config.toml:\n"+
			"  [sandbox_workspace_write]\n  network_access = true\n  writable_roots = [%q]\n", hooksPath, confPath, filepath.Join(h, "cache"))
	}
	return err
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
