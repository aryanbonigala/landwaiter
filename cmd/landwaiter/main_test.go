package main

import (
	"flag"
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
