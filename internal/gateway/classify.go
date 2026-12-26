package gateway

import (
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
)

var (
	reNPM       = regexp.MustCompile(`^/(?:.*?/)??((?:@[^/]+/)?[^/@]+)/-/(?:@[^/]+/)?([^/]+)\.tgz$`)
	reMirrorCDN = regexp.MustCompile(`^/packages/((?:@[^/]+/)?[^/@]+)/([^/]+)/[^/]+\.tgz$`)
	reWheel     = regexp.MustCompile(`^([A-Za-z0-9._]+)-([^-]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+\.whl$`)
	reSdist     = regexp.MustCompile(`^(.+)-([^-]+)\.(?:tar\.gz|tar\.bz2|zip|tgz)$`)
	reCrate     = regexp.MustCompile(`^/(?:api/v1/)?crates/([^/]+)/(?:([^/]+)/download|[^/]+-(\d[^/]*)\.crate)$`)
	rePython    = regexp.MustCompile(`(?i)^(?:pip|uv|poetry|pdm)/`)
	reSepRun    = regexp.MustCompile(`[-_.]+`)
)

// identify derives a package identity from the URL a registry serves it at.
func identify(host, p string) artifact.Ref {
	if d, err := url.PathUnescape(p); err == nil {
		p = d
	}
	if m := reNPM.FindStringSubmatch(p); m != nil {
		name := m[1]
		short := path.Base(name)
		if v, ok := strings.CutPrefix(m[2], short+"-"); ok {
			return artifact.Ref{Kind: artifact.NPM, Name: name, Version: v}
		}
	}
	if m := reMirrorCDN.FindStringSubmatch(p); m != nil && host == "cdn.npmmirror.com" {
		return artifact.Ref{Kind: artifact.NPM, Name: m[1], Version: m[2]}
	}
	file := path.Base(p)
	if host == "files.pythonhosted.org" || strings.HasSuffix(file, ".whl") {
		m := reWheel.FindStringSubmatch(file)
		if m == nil {
			m = reSdist.FindStringSubmatch(file)
		}
		if m != nil {
			return artifact.Ref{Kind: artifact.PyPI, Name: strings.ToLower(reSepRun.ReplaceAllString(m[1], "-")), Version: m[2]}
		}
	}
	if host == "static.crates.io" || host == "crates.io" {
		if m := reCrate.FindStringSubmatch(p); m != nil {
			return artifact.Ref{Kind: artifact.Crate, Name: m[1], Version: m[2] + m[3]}
		}
	}
	return artifact.Ref{Kind: artifact.File}
}

// asPython names a source distribution from a registry whose files do not say
// so. pip, uv and Poetry download nothing else from one.
func asPython(ref artifact.Ref, p, agent string) artifact.Ref {
	if ref.Kind != artifact.File || !rePython.MatchString(agent) {
		return ref
	}
	if d, err := url.PathUnescape(p); err == nil {
		p = d
	}
	if m := reSdist.FindStringSubmatch(path.Base(p)); m != nil {
		return artifact.Ref{Kind: artifact.PyPI, Name: strings.ToLower(reSepRun.ReplaceAllString(m[1], "-")), Version: m[2]}
	}
	return ref
}

var npmHosts = []string{"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "npm.jsr.io"}

// registryHosts serve only named packages. An archive from one of them that
// cannot be named cannot be looked up, which is a failed check.
var registryHosts = []string{"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com", "files.pythonhosted.org", "static.crates.io"}

// sourceURL is a URL without credentials, query or fragment, which may hold
// signatures and tokens.
func sourceURL(scheme, host string, u *url.URL) string {
	return (&url.URL{Scheme: scheme, Host: host, Path: u.Path}).String()
}

var (
	reRunnableExt = regexp.MustCompile(`(?i)\.(?:sh|bash|zsh|fish|ps1|psm1|bat|cmd|py|pyz|rb|pl|php|lua|m?js|cjs|ts|tgz|gz|bz2|xz|zst|zip|tar|7z|rar|whl|egg|crate|gem|jar|war|exe|msi|dll|so|dylib|dmg|pkg|deb|rpm|apk|appimage|vsix|crx|xpi|mdc|skill|mcpb|bin|run|node|wasm|ipynb|pkl|pt|pth|ckpt)$`)
	reArchiveExt  = regexp.MustCompile(`(?i)\.(?:tgz|tar\.gz|tbz2?|tar\.bz2|tar|zip|whl|crate)$`)
	reAgentFile   = regexp.MustCompile(`(?i)/(?:SKILL|CLAUDE|AGENTS|GEMINI)\.md$`)
	reShebang     = regexp.MustCompile(`^(?:\xef\xbb\xbf)?#!`)
	rawHosts      = []string{"raw.githubusercontent.com", "gist.githubusercontent.com", "codeload.github.com",
		"objects.githubusercontent.com", "release-assets.githubusercontent.com", "files.pythonhosted.org", "static.crates.io"}
)

// runnableName reports whether a path names something that is run or obeyed.
func runnableName(p string) bool {
	return reRunnableExt.MatchString(p) || reAgentFile.MatchString(p)
}

// claimsArchive reports whether the first or the last address, or the name that
// the server suggests, is that of an archive that can be inspected.
func claimsArchive(first, last string, h http.Header) bool {
	_, p, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	return reArchiveExt.MatchString(first) || reArchiveExt.MatchString(last) || reArchiveExt.MatchString(p["filename"])
}

// isArtifact decides whether a successful response must be inspected.
// The bytes are checked first, because a server chooses its own headers.
func isArtifact(host, p, contentType string, head []byte) bool {
	if artifact.Sniff(head) != artifact.FmtUnknown || reShebang.Match(head) {
		return true
	}
	if strings.HasSuffix(p, ".whl.metadata") || strings.HasSuffix(p, ".tar.gz.metadata") {
		return false
	}
	if matchHost(host, npmHosts) && !strings.HasSuffix(p, ".tgz") {
		return false // package metadata; packages may be named "ipaddr.js"
	}
	if matchHost(host, rawHosts) || runnableName(p) {
		return true
	}
	ct := strings.ToLower(contentType)
	for _, s := range []string{"shellscript", "x-sh", "javascript", "octet-stream", "x-python", "zip", "x-tar", "gzip", "executable"} {
		if strings.Contains(ct, s) {
			return true
		}
	}
	return false
}
