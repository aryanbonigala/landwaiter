package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOne(t *testing.T) {
	for in, want := range map[string]string{"--json x": "x json", "x --json": "x json", "x": "x", "--json": "", "x y": "", "x --json y": "", "": ""} {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		json := fs.Bool("json", false, "")
		got, ok := parseOne(fs, strings.Fields(in))
		if !ok {
			got = ""
		} else if *json {
			got += " json"
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestWgetEnvLeavesUserSettingsAlone(t *testing.T) {
	h, home := t.TempDir(), t.TempDir()
	os.Mkdir(filepath.Join(h, "ca"), 0o700)
	t.Setenv("HOME", home)
	t.Setenv("WGETRC", "")
	if got := wgetEnv(h); len(got) != 1 {
		t.Errorf("no settings: got %v", got)
	}
	os.WriteFile(filepath.Join(home, ".wgetrc"), nil, 0o600)
	if got := wgetEnv(h); got != nil {
		t.Errorf("own ~/.wgetrc: got %v", got)
	}
	os.Remove(filepath.Join(home, ".wgetrc"))
	t.Setenv("WGETRC", "/mine")
	if got := wgetEnv(h); got != nil {
		t.Errorf("own WGETRC: got %v", got)
	}
}

func TestNoProxyLoginKeepsExistingSettings(t *testing.T) {
	for count, want := range map[string]string{"": "GIT_CONFIG_COUNT=1", "2": "GIT_CONFIG_COUNT=3", "junk": "GIT_CONFIG_COUNT=1"} {
		if got := noProxyLogin(count); got[2] != want {
			t.Errorf("%q: got %v, want %s", count, got, want)
		}
	}
	if got := noProxyLogin("2")[0]; !strings.HasPrefix(got, "GIT_CONFIG_KEY_2=") {
		t.Errorf("overwrites an existing setting: %s", got)
	}
}
