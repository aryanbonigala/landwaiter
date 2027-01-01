package enforce

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestCopyGit(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	away := filepath.Dir(secret)
	sub := t // the case that runs
	link := func(to, from string) {
		if err := os.Symlink(to, from); err != nil {
			sub.Skip(err) // Windows may not allow it
		}
	}
	write := func(p, s string, mode os.FileMode) {
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		make func(git string)
		want []string
		err  string
	}{
		"ordinary": {func(git string) {
			os.MkdirAll(filepath.Join(git, "hooks", "more"), 0o755)
			write(filepath.Join(git, "hooks", "pre-commit"), "#!/bin/sh", 0o755)
			write(filepath.Join(git, "hooks", "more", "x"), "x", 0o644)
			write(filepath.Join(git, "config"), "[core]", 0o644)
		}, []string{".git/hooks", ".git/config"}, ""},
		"no repository": {func(string) {}, nil, ""},
		"worktree":      {func(git string) { write(git, "gitdir: /elsewhere", 0o644) }, nil, ""},
		"only config": {func(git string) {
			os.Mkdir(git, 0o755)
			write(filepath.Join(git, "config"), "[core]", 0o644)
		}, []string{".git/config"}, ""},
		"linked .git":   {func(git string) { link(away, git) }, nil, "link"},
		"linked hooks":  {func(git string) { os.Mkdir(git, 0o755); link(away, filepath.Join(git, "hooks")) }, nil, "link"},
		"linked config": {func(git string) { os.Mkdir(git, 0o755); link(secret, filepath.Join(git, "config")) }, nil, "link"},
		"linked hook": {func(git string) {
			os.MkdirAll(filepath.Join(git, "hooks"), 0o755)
			link(secret, filepath.Join(git, "hooks", "pre-commit"))
			link("../../scripts/lint", filepath.Join(git, "hooks", "pre-push"))
		}, []string{".git/hooks"}, ""},
		"too large": {func(git string) {
			os.Mkdir(git, 0o755)
			write(filepath.Join(git, "config"), "", 0o644)
			if err := os.Truncate(filepath.Join(git, "config"), 1<<40); err != nil {
				sub.Skip(err)
			}
		}, nil, "16 MB"},
	} {
		t.Run(name, func(t *testing.T) {
			sub = t
			ws, dir := t.TempDir(), t.TempDir()
			tc.make(filepath.Join(ws, ".git"))
			got, err := copyGit(ws, dir)
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("error %v, want %q", err, tc.err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
				if b, _ := os.ReadFile(p); d.Type().IsRegular() && strings.Contains(string(b), "CANARY") {
					t.Errorf("%s has the secret", p)
				}
				return nil
			})
			if name == "ordinary" {
				st, err := os.Stat(filepath.Join(dir, "hooks", "pre-commit"))
				if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o700 {
					t.Errorf("hook: %v %v", st, err)
				}
				if b, _ := os.ReadFile(filepath.Join(dir, "config")); string(b) != "[core]" {
					t.Errorf("config: %q", b)
				}
			}
		})
	}
}
