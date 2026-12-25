package analyze

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// What programs name when they start others, use the network or look around.
// Spelled out in code these are ordinary. Encoded, somebody is hiding them.
var tellingNames = []string{"axios", "child_process", "eval", "exec", "execSync", "homedir", "hostname", "http", "https",
	"node-fetch", "os.system", "readFileSync", "request", "require", "spawn", "spawnSync", "subprocess", "urllib.request", "userInfo", "username"}

var reURL = regexp.MustCompile(`^https?://[\w.-]+\.\w+`)

// Nobody writes these in pieces, 'chi' + 'ld_process', without a reason.
var (
	reJoined    = regexp.MustCompile(`(?:["'][\w.-]{1,12}["']\s*\+\s*){1,20}["'][\w.-]{1,12}["']`)
	notInString = strings.NewReplacer(`"`, "", `'`, "", "+", "", " ", "", "\t", "", "\n", "", "\r", "")
	splitNames  = map[string]bool{"child_process": true, "execSync": true, "spawn": true, "spawnSync": true, "eval": true,
		"rundll32": true, "powershell": true, "powershell.exe": true, "cmd.exe": true, "subprocess": true, "os.system": true}
)

// splitName finds one of splitNames written in pieces. It looks only where a
// plus sign stands between two quotes.
func splitName(b []byte) (hit, bool) {
	quote := func(i, step int) bool {
		for i += step; i >= 0 && i < len(b); i += step {
			switch b[i] {
			case ' ', '\t', '\n', '\r':
			default:
				return b[i] == '"' || b[i] == '\''
			}
		}
		return false
	}
	for i := 0; ; i++ {
		n := bytes.IndexByte(b[i:], '+')
		if n < 0 {
			return hit{}, false
		}
		i += n
		if !quote(i, -1) || !quote(i, 1) {
			continue
		}
		from, to := max(0, i-60), min(len(b), i+300)
		m := reJoined.FindIndex(b[from:to])
		for m != nil && from+m[1] <= i { // an earlier pair
			from += m[1]
			m = reJoined.FindIndex(b[from:to])
		}
		if m == nil {
			continue
		}
		if splitNames[notInString.Replace(string(b[from+m[0]:from+m[1]]))] {
			return hit{from + m[0], from + m[1]}, true
		}
		i = max(i, from+m[1]-1)
	}
}

const (
	maxDecoded = 4 << 20 // for one file
	maxLayers  = 3
)

// literals decodes the hex and base64 strings in b. It reports whether they
// hide names or addresses, and whether they contain program code.
func literals(b []byte, layer int) (capability, map[capability]hit) {
	var caps capability
	hits := map[capability]hit{}
	names := map[string]bool{}
	budget := maxDecoded
	for i := 0; i < len(b); {
		q := bytes.IndexAny(b[i:], "\"'`")
		if q < 0 {
			break
		}
		start := i + q + 1
		end := start
		for end < len(b) && isBase64(b[end]) {
			end++
		}
		i = max(end, start)
		if end >= len(b) || b[end] != b[start-1] || end-start < 8 {
			continue
		}
		at := hit{start - 1, min(end+1, start+200)}
		text := decode(b[start:end])
		if text == nil {
			continue
		}
		if len(text) <= 300 {
			s := string(text)
			if slices.Contains(tellingNames, s) || reURL.MatchString(s) && isHex(b[start:end]) {
				if names[s] = true; len(names) == 1 {
					hits[capHiddenName] = at
				}
				if len(names) >= 2 || s == "child_process" || s == "os.system" {
					caps |= capHiddenName
				}
			}
		}
		if len(text) < 60 || caps.has(capHiddenCode) || layer >= maxLayers || len(text) > budget {
			continue
		}
		budget -= len(text)
		if inner, _ := scanLayer(text, layer+1); inner.any(capExec|capDynamicCode|capDecodeExec|capHiddenCode|capPipeShell|capCredFile|capFetchRun) || inner.has(capEnvHarvest|capNetwork) {
			caps |= capHiddenCode
			hits[capHiddenCode] = at
		}
	}
	if h, ok := splitName(b); ok {
		caps |= capHiddenName
		hits[capHiddenName] = h
	}
	if !caps.has(capHiddenName) {
		delete(hits, capHiddenName)
	}
	return caps, hits
}

// decode returns the text that s encodes, or nil if it does not encode text.
func decode(s []byte) []byte {
	var out []byte
	var err error
	if len(s)%2 == 0 && isHex(s) {
		out, err = hex.DecodeString(string(s))
	} else {
		out, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(string(s), "="))
	}
	if err != nil || len(out) < 4 {
		return nil
	}
	for i := 0; i < min(len(out), 400); {
		r, n := utf8.DecodeRune(out[i:])
		if r == utf8.RuneError && n <= 1 || r == 0x7f || r < ' ' && r != '\n' && r != '\r' && r != '\t' {
			return nil
		}
		i += n
	}
	return out
}

func isBase64(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

func isHex(s []byte) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
