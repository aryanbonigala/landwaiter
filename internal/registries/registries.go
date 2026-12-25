// Package registries finds the package registries that a user or project has
// configured, so that the gateway inspects them as well as the public ones.
// It only ever adds hosts to inspect. Whoever writes to the list cannot use it
// to avoid an inspection.
package registries

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	file    = "registries.json"
	keep    = 1000 // hosts remembered from other places than the current one
	maxSize = 1 << 20
)

var (
	// npm, Yarn, Bun, pip, uv and Poetry settings that name a registry.
	reSetting = regexp.MustCompile(`(?im)^[ \t]*(?:(?:@[\w.~-]+:)?registry|npmRegistryServer|(?:-i|--index-url|--extra-index-url)|(?:extra-)?index-url|url)[ \t]*[=: ][ \t]*\[?[ \t]*["']?(https?://[^\s"',\]]+)`)
	// pip.conf continues a list on indented lines.
	reIndented = regexp.MustCompile(`(?m)^[ \t]+(https?://\S+)`)
	// Directories that a command moves to or names before it installs.
	reDir     = regexp.MustCompile(`(?:\bcd|--prefix|--directory|--project|--cwd|--dir|-C)[= ]+(?:"([^"]+)"|'([^']+)'|([^\s;&|)"']+))`)
	reFlag    = regexp.MustCompile(`(?:--registry|--index-url|--extra-index-url|--default-index|--index|-i)[= ]+["']?(?:[\w.-]+=)?(https?://[^\s"';|&)]+)`)
	reURL     = regexp.MustCompile(`https?://[^\s"',]+`)
	reSection = regexp.MustCompile(`(?m)^[ \t]*\[`)

	variables = []string{"npm_config_registry", "NPM_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY",
		"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL"}
	personal = []string{".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml", ".pip/pip.conf", ".config/pip/pip.conf",
		"Library/Application Support/pip/pip.conf", ".config/uv/uv.toml"}
	project = []string{".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "uv.toml", "pip.conf", "pyproject.toml", "requirements*.txt"}
)

// Find returns the registry hosts in the user's settings, in those of dir and
// the directories above it, and in command and the directories it names.
func Find(home, dir, command string) []string {
	hosts := map[string]bool{}
	add := func(found [][]string) {
		for _, m := range found {
			if h := host(m[len(m)-1]); h != "" {
				hosts[h] = true
			}
		}
	}
	add(reFlag.FindAllStringSubmatch(command, -1))
	for _, v := range variables {
		add(reURL.FindAllStringSubmatch(os.Getenv(v), -1))
	}
	read := func(p string) {
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() || st.Size() > maxSize {
			return
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return
		}
		s := string(b)
		switch filepath.Base(p) {
		case "pyproject.toml":
			s = indexSections(s)
		case "pip.conf":
			add(reIndented.FindAllStringSubmatch(s, -1))
		}
		add(reSetting.FindAllStringSubmatch(s, -1))
	}
	for _, f := range personal {
		read(filepath.Join(home, f))
	}
	dirs := []string{dir}
	for _, m := range reDir.FindAllStringSubmatch(command, 20) {
		d := m[1] + m[2] + m[3]
		if rest, ok := strings.CutPrefix(d, "~/"); ok {
			d = filepath.Join(home, rest)
		}
		if !filepath.IsAbs(d) {
			d = filepath.Join(dirs[len(dirs)-1], d) // cd a && cd b
		}
		dirs = append(dirs, d)
	}
	seen := map[string]bool{home: true, "": true}
	for _, dir := range dirs {
		for range 30 {
			if seen[dir] {
				break
			}
			seen[dir] = true
			for _, f := range project {
				found, _ := filepath.Glob(filepath.Join(escape(dir), f))
				for _, p := range found {
					read(p)
				}
			}
			dir = filepath.Dir(dir)
		}
	}
	var out []string
	for h := range hosts {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// escape stops Glob from giving characters of a directory name a meaning.
func escape(dir string) string {
	return regexp.MustCompile(`[\\*?\[]`).ReplaceAllString(dir, `\$0`)
}

// indexSections keeps the parts of a pyproject.toml that name package indexes,
// because it also holds links to the project's web pages.
func indexSections(s string) string {
	at := reSection.FindAllStringIndex(s, -1)
	var b strings.Builder
	for i, m := range at {
		end := len(s)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		if part := s[m[0]:end]; strings.Contains(strings.SplitN(part, "\n", 2)[0], "tool.uv") || strings.Contains(strings.SplitN(part, "\n", 2)[0], "tool.poetry.source") {
			b.WriteString(part)
		}
	}
	return b.String()
}

func host(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip := net.ParseIP(h); h == "" || h == "localhost" || ip != nil && ip.IsLoopback() || strings.ContainsAny(h, "$*{}%") {
		return "" // local ones do not go through the proxy
	}
	return h
}

// Add remembers hosts in the state directory.
func Add(state string, hosts []string) error {
	known, err := Load(state)
	if err != nil {
		known = nil // rewrite a damaged list
	}
	have := map[string]bool{}
	for _, h := range known {
		have[h] = true
	}
	if err == nil && !slices.ContainsFunc(hosts, func(h string) bool { return !have[h] }) {
		return nil
	}
	now := map[string]bool{}
	for _, h := range hosts {
		now[h] = true
	}
	// Only hosts that were found somewhere else may be forgotten, so a project
	// cannot push out the registry that is about to be used.
	all := slices.DeleteFunc(slices.Clone(known), func(h string) bool { return now[h] })
	all = append(all[max(0, len(all)-keep):], hosts...)
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	t, err := os.CreateTemp(state, "registries-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(b)
	if cerr := t.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(t.Name(), filepath.Join(state, file))
}

// Changed returns when the list was last written, or the zero time.
func Changed(state string) time.Time {
	st, err := os.Stat(filepath.Join(state, file))
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// Load returns the remembered hosts.
func Load(state string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(state, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var hosts []string
	err = json.Unmarshal(b, &hosts)
	return hosts, err
}
