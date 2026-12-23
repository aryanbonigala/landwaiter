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
