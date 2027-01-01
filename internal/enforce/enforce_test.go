package enforce

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWithin(t *testing.T) {
	for _, tc := range []struct {
		inner, outer string
		want         bool
	}{
		{"/a/b", "/a", true},
		{"/a", "/a", true},
		{"/a/b/c", "/a/b", true},
		{"/a", "/a/b", false},
		{"/ab", "/a", false},
		{"/a/../b", "/a", false},
		{"/b", "/a", false},
	} {
		if got := within(tc.inner, tc.outer); got != tc.want {
			t.Errorf("within(%q, %q) = %v, want %v", tc.inner, tc.outer, got, tc.want)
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
		code, err := Run(context.Background(), Options{Home: t.TempDir(), Workspace: u, Command: []string{"true"}}, envFor)
		if err == nil || code != 1 || !strings.Contains(err.Error(), "home") {
			t.Fatalf("code %d err %v", code, err)
		}
	})
}
