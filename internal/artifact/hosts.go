package artifact

import (
	"slices"
	"strings"
)

// Host is a server that is known to serve software. Everything it returns is
// inspected, apart from the metadata that the gateway recognises. This is the only
// list of them: more come from the user's settings and from inspect_hosts.
type Host struct {
	Name string
	// NPM is set for registries that speak the protocol of npm.
	NPM bool
	// Named is set if it serves only named packages.
	Named bool
	// Files is set if it serves nothing but files that others put there.
	Files bool
	// Site is the domain that packages commonly link to, if there is one.
	Site string
}

// Hosts are the servers that are known without any settings.
var Hosts = []Host{
	{Name: "registry.npmjs.org", NPM: true, Named: true, Site: "npmjs.org"},
	{Name: "registry.yarnpkg.com", NPM: true, Named: true, Site: "yarnpkg.com"},
	{Name: "registry.npmmirror.com", NPM: true, Named: true, Site: "npmmirror.com"},
	{Name: "cdn.npmmirror.com"},
	{Name: "npm.jsr.io", NPM: true, Site: "jsr.io"},
	{Name: "pypi.org"},
	{Name: "files.pythonhosted.org", Named: true, Files: true},
	{Name: "download.pytorch.org"},
	{Name: "static.crates.io", Named: true, Files: true},
	{Name: "index.crates.io"},
	{Name: "crates.io"},
	{Name: "github.com", Site: "github.com"},
	{Name: "codeload.github.com", Files: true},
	{Name: "gist.github.com"},
	{Name: "raw.githubusercontent.com", Files: true, Site: "githubusercontent.com"},
	{Name: "gist.githubusercontent.com", Files: true},
	{Name: "objects.githubusercontent.com", Files: true},
	{Name: "release-assets.githubusercontent.com", Files: true},
	{Name: "media.githubusercontent.com"},
	{Name: "gitlab.com", Site: "gitlab.com"},
	{Name: "bitbucket.org", Site: "bitbucket.org"},
	{Name: "codeberg.org"},
	// SheetJS publishes on its own server.
	{Name: "cdn.sheetjs.com", Site: "cdn.sheetjs.com"},
}

// HostNames returns the names of the hosts that is accepts.
func HostNames(is func(Host) bool) (names []string) {
	for _, h := range Hosts {
		if is(h) {
			names = append(names, h.Name)
		}
	}
	return names
}

// MatchHost reports whether host is in the list. A leading dot in the list
// matches subdomains.
func MatchHost(host string, list []string) bool {
	return slices.ContainsFunc(list, func(h string) bool {
		return host == h || strings.HasPrefix(h, ".") && strings.HasSuffix(host, h)
	})
}
