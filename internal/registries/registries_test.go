package registries

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFind(t *testing.T) {
	for _, v := range variables {
		t.Setenv(v, "")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "work", "odd[name]", "pkg")
	write(t, filepath.Join(home, ".npmrc"), "proxy=http://proxy.example\nregistry=https://a.example/npm/\n@corp:registry = \"https://b.example\"\n//b.example/:_authToken=x\n; registry=https://no.example\n")
	write(t, filepath.Join(home, ".config/pip/pip.conf"), "[global]\nindex-url = https://user:pw@c.example/simple\nextra-index-url =\n    https://d.example/simple\n    https://e.example/simple\n")
	write(t, filepath.Join(home, "work", ".yarnrc.yml"), "npmRegistryServer: \"https://f.example\"\n")
	write(t, filepath.Join(dir, "requirements-dev.txt"), "--extra-index-url https://g.example/simple\nx @ https://no.example/x.whl\n")
	write(t, filepath.Join(dir, "pyproject.toml"), "[project.urls]\nurl = \"https://no.example\"\n[[tool.uv.index]]\nname = \"i\"\nurl = \"https://h.example/simple\"\n[tool.other]\nurl = \"https://no.example\"\n[[tool.poetry.source]]\nurl = \"https://i.example\"\n")
	write(t, filepath.Join(dir, ".npmrc"), "registry=${REGISTRY}\nregistry=http://localhost:4873/\nregistry=http://127.0.0.1:1/\n")
	t.Setenv("UV_INDEX", "corp=https://j.example/simple https://k.example/simple")
	got := Find(home, dir, "npm i --registry https://l.example && pip install -i=https://m.example/simple x; curl https://no.example")
	want := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example", "i.example", "j.example", "k.example", "l.example", "m.example"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestAddKeepsAndMerges(t *testing.T) {
	d := t.TempDir()
	for _, h := range [][]string{{"a.example"}, {"b.example", "a.example"}, nil} {
		if err := Add(d, h); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := Load(d); err != nil || !slices.Equal(got, []string{"b.example", "a.example"}) {
		t.Errorf("%v, %v", got, err)
	}
	write(t, filepath.Join(d, file), "{")
	if err := Add(d, []string{"c.example"}); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(d); err != nil || !slices.Equal(got, []string{"c.example"}) {
		t.Errorf("after damage: %v, %v", got, err)
	}
}

func TestDirectoriesInTheCommand(t *testing.T) {
	for _, v := range variables {
		t.Setenv(v, "")
	}
	home := t.TempDir()
	dir := filepath.Join(home, "p")
	write(t, filepath.Join(dir, "sub", "deep", ".npmrc"), "registry=https://a.example\n")
	write(t, filepath.Join(dir, "with space", ".npmrc"), "registry=https://b.example\n")
	write(t, filepath.Join(home, "q", ".npmrc"), "registry=https://c.example\n")
	for cmd, want := range map[string]string{
		"cd sub && cd deep && npm install": "a.example",
		`cd "with space"; npm i`:           "b.example",
		"npm --prefix ../q install":        "c.example",
		"cd ~/q && npm ci":                 "c.example",
	} {
		if got := Find(home, dir, cmd); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v", cmd, got)
		}
	}
}

func TestAProjectCannotPushOutARegistry(t *testing.T) {
	d := t.TempDir()
	flood := []string{"real.example"}
	for i := range 3 * keep {
		flood = append(flood, fmt.Sprintf("x%d.example", i))
	}
	if err := Add(d, flood); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(d); err != nil || len(got) != len(flood) {
		t.Fatalf("%d hosts, %v", len(got), err)
	}
	if err := Add(d, []string{"new.example"}); err != nil {
		t.Fatal(err)
	}
	if err := Add(d, []string{"real.example"}); err != nil {
		t.Fatal(err)
	}
	if got, err := Load(d); err != nil || len(got) > keep+1 || !slices.Contains(got, "real.example") || !slices.Contains(got, "new.example") {
		t.Errorf("%d hosts, %v", len(got), err)
	}
}
