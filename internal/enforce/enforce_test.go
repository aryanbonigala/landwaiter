package enforce

import (
	"context"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHolds(t *testing.T) {
	root := t.TempDir()
	at := func(p string) string { return filepath.Join(root, filepath.FromSlash(p)) }
	for _, d := range []string{"a/b/c", "ab", "disk/me"} {
		if err := os.MkdirAll(at(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		dir, p string
		want   bool
	}{
		{at("a"), at("a/b"), true},
		{at("a"), at("a"), true},
		{at("a/b"), at("a/b/c"), true},
		{at("a/b"), at("a"), false},
		{at("a"), at("ab"), false},
		{at("a"), at("a") + "/../ab", false},
		{".", at("a/b"), true},
		{".", at("a"), true},
		{"..", at("a"), true},
		{".", at("ab"), false},
		{at("a"), at("a/missing"), true},
		{at("ab"), at("a/missing"), false},
		{at("missing"), at("a"), true},
	}
	if os.Symlink(at("disk/me"), at("a/me")) == nil { // Windows may not allow it
		cases = append(cases, []struct {
			dir, p string
			want   bool
		}{
			{at("a"), at("a/me"), true},
			{at("disk"), at("a/me"), true},
			{at("a/me"), at("disk/me"), true},
			{at("ab"), at("a/me"), false},
		}...)
	}
	if _, err := os.Stat(at("A")); err == nil { // capitals make no difference here
		cases = append(cases, struct {
			dir, p string
			want   bool
		}{at("A"), at("a/b"), true})
	}
	t.Chdir(at("a"))
	for _, tc := range cases {
		if got := private.Holds(tc.dir, tc.p); got != tc.want {
			t.Errorf("private.Holds(%q, %q) = %v, want %v", tc.dir, tc.p, got, tc.want)
		}
	}
}

func TestRunRefusesWithoutDocker(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	envFor := func(string, string, string) []string { return nil }

	t.Run("no command", func(t *testing.T) {
		code, err := Run(context.Background(), Options{Home: t.TempDir(), Workspace: t.TempDir()}, envFor)
		if err == nil || code != 1 {
			t.Fatalf("code %d err %v", code, err)
		}
	})

	t.Run("missing workspace", func(t *testing.T) {
		code, err := Run(context.Background(), Options{Home: t.TempDir(), Workspace: filepath.Join(t.TempDir(), "missing"), Command: []string{"true"}}, envFor)
		if err == nil || code != 1 {
			t.Fatalf("code %d err %v", code, err)
		}
	})

	t.Run("workspace contains landwaiter state", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "state")
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
		code, err := Run(context.Background(), Options{Home: home, Workspace: root, Command: []string{"true"}}, envFor)
		if err == nil || code != 1 || !strings.Contains(err.Error(), "landwaiter") {
			t.Fatalf("code %d err %v", code, err)
		}
	})

	t.Run("workspace with a comma", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "x,src=", "y")
		if err := os.MkdirAll(ws, 0o700); err != nil {
			t.Fatal(err)
		}
		code, err := Run(context.Background(), Options{Home: t.TempDir(), Workspace: ws, Command: []string{"true"}}, envFor)
		if err == nil || code != 1 || !strings.Contains(err.Error(), "comma") {
			t.Fatalf("code %d err %v", code, err)
		}
	})

	t.Run("workspace is landwaiter state", func(t *testing.T) {
		home := t.TempDir()
		code, err := Run(context.Background(), Options{Home: home, Workspace: home, Command: []string{"true"}}, envFor)
		if err == nil || code != 1 || !strings.Contains(err.Error(), "landwaiter") {
			t.Fatalf("code %d err %v", code, err)
		}
	})

	t.Run("workspace contains user home", func(t *testing.T) {
		u := t.TempDir() // the real one holds the temporary files on Windows, and so the state
		t.Setenv("HOME", u)
		t.Setenv("USERPROFILE", u)
		t.Chdir(u)
		for _, w := range []string{u, ".", filepath.Dir(u)} {
			code, err := Run(context.Background(), Options{Home: t.TempDir(), Workspace: w, Command: []string{"true"}}, envFor)
			if err == nil || code != 1 || !strings.Contains(err.Error(), "contains") {
				t.Fatalf("%s: code %d err %v", w, code, err)
			}
		}
	})
}
