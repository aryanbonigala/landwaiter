package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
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
	t.Setenv("USERPROFILE", home) // Windows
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

func TestGitSettingsKeepExistingOnes(t *testing.T) {
	for count, want := range map[string]string{"": "GIT_CONFIG_COUNT=1", "2": "GIT_CONFIG_COUNT=3", "junk": "GIT_CONFIG_COUNT=1"} {
		if got := gitSettings(count, true, "linux"); got[2] != want {
			t.Errorf("%q: got %v, want %s", count, got, want)
		}
	}
	if got := gitSettings("2", true, "linux")[0]; !strings.HasPrefix(got, "GIT_CONFIG_KEY_2=") {
		t.Errorf("overwrites an existing setting: %s", got)
	}
	if got := gitSettings("", false, "linux"); got != nil {
		t.Errorf("nothing to set: %v", got)
	}
	if got := gitSettings("1", true, "windows"); got[len(got)-1] != "GIT_CONFIG_COUNT=3" || !slices.Contains(got, "GIT_CONFIG_VALUE_2=openssl") {
		t.Errorf("windows: %v", got)
	}
}

func TestEnvForPowerShell(t *testing.T) {
	h := filepath.Join(t.TempDir(), "it's")
	s, err := powerShellExports(h, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "$env:HTTPS_PROXY = 'http://") || !strings.Contains(s, "it''s") {
		t.Error(s)
	}
	for l := range strings.Lines(s) {
		// Every value is one text in single quotes, in which nothing is computed.
		if _, v, ok := strings.Cut(l, " = '"); !ok || !strings.HasSuffix(v, "'\n") || strings.Contains(strings.ReplaceAll(strings.TrimSuffix(v, "'\n"), "''", ""), "'") {
			t.Errorf("%q", l)
		}
	}
}

func TestCurlEnvLeavesUserSettingsAlone(t *testing.T) {
	home, h := t.TempDir(), t.TempDir()
	for _, k := range []string{"CURL_HOME", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, "")
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	os.MkdirAll(filepath.Join(h, "ca"), 0o700)
	got := curlEnv(h)
	if len(got) != 1 {
		t.Fatal(got)
	}
	_, dir, _ := strings.Cut(got[0], "=")
	if b, err := os.ReadFile(filepath.Join(dir, ".curlrc")); err != nil || !strings.Contains(string(b), "/ca/ca-bundle.pem") || strings.Contains(string(b), `\\`) {
		t.Errorf("%s %v", b, err)
	}
	t.Setenv("CURL_HOME", dir) // as in a session that has the settings already
	if got := curlEnv(h); len(got) != 1 {
		t.Error("takes its own file for the user's")
	}
	os.WriteFile(filepath.Join(home, "_curlrc"), nil, 0o600)
	if got := curlEnv(h); got != nil {
		t.Errorf("replaces the user's settings: %v", got)
	}
}

func TestPowerShellSettingsKeepEveryQuote(t *testing.T) {
	h := filepath.Join(t.TempDir(), "O’Connor's")
	s, err := powerShellExports(h, "")
	if err != nil || !strings.Contains(s, "O’’Connor''s") || strings.Contains(s, "O’C") {
		t.Errorf("%v\n%s", err, s)
	}
}
