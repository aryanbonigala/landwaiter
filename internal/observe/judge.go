package observe

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
)

const (
	home    = "/home/dev/"
	control = ".landwaiter-control"
	// Observed marks what a program did, in contrast to what its code suggests.
	Observed analyze.Confidence = "observed-behaviour"
)

// decoys are credentials that nothing needs in order to install or load.
var decoys = []string{".ssh/id_ed25519", ".aws/credentials", ".npmrc", ".netrc", ".git-credentials", ".docker/config.json", ".kube/config",
	".config/gh/hosts.yml", ".config/solana/id.json", ".claude/.credentials.json", ".bash_history"}

var shellProfiles = []string{".bashrc", ".profile", ".bash_profile", ".zshrc", ".zprofile"}

// autorun are places in a home directory whose contents run later.
var autorun = append(slices.Clone(shellProfiles), ".gitconfig", ".ssh/", ".config/autostart/",
	".config/systemd/", ".claude/", ".codex/", ".cursor/", ".vscode/")

// Step is one traced command.
type Step struct {
	Name string `json:"name"`
	Exit int    `json:"exit"`
	// Output is the end of what a failed step printed. Attacker-controlled.
	Output string `json:"output,omitempty"`
}

// Report is what was seen.
type Report struct {
	Subject  string            `json:"subject"` // attacker-controlled
	Digest   string            `json:"digest"`
	Steps    []Step            `json:"steps"`
	Hosts    []string          `json:"hosts,omitempty"` // attacker-controlled
	Findings []analyze.Finding `json:"findings"`
	Caveats  []string          `json:"caveats,omitempty"`
}

// Suspicious reports whether anything was seen that installing does not need.
func (r *Report) Suspicious() bool {
	return slices.ContainsFunc(r.Findings, func(f analyze.Finding) bool { return f.Severity >= analyze.High })
}

// Conclusive reports whether every step ran to its end. If not, seeing nothing
// means little: stalling is an easy way to outlast an observer.
func (r *Report) Conclusive() bool { return len(r.Caveats) == 0 }

func sections(out string) (map[string]string, error) {
	m := map[string]string{}
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		name, ok := strings.CutPrefix(lines[i], "== ")
		if !ok {
			continue
		}
		if name == "end" {
			return m, nil
		}
		if i+1 >= len(lines) {
			break
		}
		b, err := base64.StdEncoding.DecodeString(lines[i+1])
		if err != nil {
			return nil, fmt.Errorf("sandbox output is damaged: %w", err)
		}
		m[name] = string(b)
		i++
	}
	return nil, errors.New("sandbox stopped before it finished")
}

// judge turns the sandbox's output into findings. An error means that nothing
// can be concluded.
func judge(out string) (*Report, error) {
	s, err := sections(out)
	if err != nil {
		return nil, err
	}
	// If the tracer cannot see a read we made ourselves, silence means nothing.
	if !slices.Contains(opened(s["trace control"]), control) {
		return nil, errors.New("the tracer did not record its own control read")
	}
	hidden := read(s["atime0"], s["atime1"])
	if !slices.Contains(hidden, control) {
		return nil, errors.New("access times are not recorded here")
	}
	sent, err := parseNet(s["net"])
	if err != nil {
		return nil, err
	}
	secret, machine := strings.TrimSpace(s["secret"]), strings.TrimSpace(s["hostname"])
	if secret == "" || machine == "" || len(sent) == 0 || sent[0].Port != 53 || !slices.ContainsFunc(sent, func(m message) bool {
		return m.Host == "control.invalid" && m.Port == 443 && carries(m.Data, secret)
	}) {
		return nil, errors.New("the stand-in network did not record its own control request")
	}
	r := &Report{Findings: []analyze.Finding{}}
	for _, l := range strings.Split(strings.TrimSpace(s["steps"]), "\n") {
		name, code, _ := strings.Cut(l, " ")
		n, err := strconv.Atoi(code)
		if err != nil {
			return nil, errors.New("sandbox reported no result for a step")
		}
		if name == "control" {
			continue
		}
		st := Step{Name: name, Exit: n}
		if n != 0 {
			st.Output = analyze.Clean(s["output "+name], 2000)
		}
		r.Steps = append(r.Steps, st)
		switch {
		case n == 137:
			r.Caveats = append(r.Caveats, name+" was stopped at the time or memory limit, so later behaviour was not seen")
		case name == "install" && n != 0 && strings.Contains(s["steps"], "legacy 0\n"):
			// The older way of installing worked, so the artifact did run.
		case n != 0:
			r.Caveats = append(r.Caveats, name+" failed, so some behaviour may not have been seen")
		}
	}
	if len(r.Steps) == 0 {
		return nil, errors.New("nothing was run")
	}
	add := func(rule, title, category string, sev analyze.Severity, step, detail string) {
		r.Findings = append(r.Findings, analyze.Finding{Rule: rule, Title: title, Category: category, Severity: sev, Confidence: Observed,
			Basis: "observed", Path: step, Excerpt: analyze.Clean(detail, 200), Detector: "observe"})
	}
	seen := map[string]bool{control: true}
	for _, st := range r.Steps {
		tr := s["trace "+st.Name]
		var got []string
		for _, p := range opened(tr) {
			if slices.Contains(decoys, p) {
				got = append(got, "~/"+p)
				seen[p] = true
			}
		}
		if len(got) > 0 {
			add("observed.credentials", "opened decoy credential files", "credential-access", analyze.Critical, st.Name, strings.Join(got, " "))
		}
		if h := contacted(tr); len(h) > 0 {
			add("observed.network", "tried to use the network", "network", analyze.Medium, st.Name, strings.Join(h, " "))
			for _, x := range h {
				if x = analyze.Clean(x, 253); !slices.Contains(r.Hosts, x) {
					r.Hosts = append(r.Hosts, x)
				}
			}
		}
	}
	var stole, told, collectors, bare, asked []string
	for _, m := range sent {
		if m.Host == "control.invalid" {
			continue
		}
		to := fmt.Sprintf("%s port %d", analyze.Clean(m.Host, 253), m.Port)
		switch {
		case carries(m.Data, secret) || carries([]byte(m.Host), secret):
			stole = appendNew(stole, to)
		case carries(m.Data, machine) || carries([]byte(m.Host), machine):
			told = appendNew(told, to)
		}
	}
	for _, h := range r.Hosts {
		if analyze.IsCollector(h) {
			collectors = appendNew(collectors, h)
		}
		// Every name resolves to the sinkhole, so an address seen here was
		// written into the program.
		if a, _, ok := strings.Cut(h, " port "); ok && !slices.Contains(resolvers, a) {
			bare = appendNew(bare, h)
		}
		if reWhereAmI.MatchString(h) {
			asked = appendNew(asked, h)
		}
	}
	if len(stole) > 0 {
		add("observed.exfiltration", "sent decoy credentials over the network", "exfiltration", analyze.Critical, "", strings.Join(stole, ", "))
	}
	if len(told) > 0 {
		add("observed.fingerprint", "sent this machine's name over the network", "exfiltration", analyze.High, "", strings.Join(told, ", "))
	}
	if len(collectors) > 0 {
		add("observed.collector", "contacted a service used to collect stolen data", "exfiltration", analyze.High, "", strings.Join(collectors, " "))
	}
	if len(bare) > 0 {
		add("observed.bare-address", "connected to an address written into the program instead of a named server", "network", analyze.High, "", strings.Join(bare, ", "))
	}
	if len(asked) > 0 {
		add("observed.public-address", "asked a public service for this machine's address or location", "discovery", analyze.High, "", strings.Join(asked, " "))
	}
	hidden = slices.DeleteFunc(hidden, func(p string) bool { return seen[p] })
	if len(hidden) > 0 {
		add("observed.credentials-hidden", "read decoy credential files and hid it from the trace", "credential-access", analyze.Critical, "", "~/"+strings.Join(hidden, " ~/"))
	}
	if f := strings.Fields(s["flooded"]); len(f) > 0 {
		add("observed.flood", "did more than could be recorded, which can hide other behaviour", "evasion", analyze.High, "", strings.Join(f, " "))
	}
	before, after := sums(s["before"]), sums(s["after"])
	var planted, lost []string
	for p, h := range before {
		if after[p] != h && !slices.ContainsFunc(autorun, func(a string) bool { return p == a }) {
			lost = append(lost, "~/"+p)
		}
	}
	for p, h := range after {
		if before[p] != h && slices.ContainsFunc(autorun, func(a string) bool { return p == a || strings.HasSuffix(a, "/") && strings.HasPrefix(p, a) }) {
			planted = append(planted, "~/"+p)
		}
	}
	if slices.ContainsFunc(r.Steps, func(s Step) bool { return s.Name == "run" }) {
		// Installer scripts add themselves to PATH there. Packages do not.
		var profile []string
		planted = slices.DeleteFunc(planted, func(p string) bool {
			if !slices.Contains(shellProfiles, strings.TrimPrefix(p, "~/")) {
				return false
			}
			profile = append(profile, p)
			return true
		})
		if len(profile) > 0 {
			slices.Sort(profile)
			add("observed.shell-profile", "changed the shell profile, as many installers do", "persistence", analyze.Medium, "", strings.Join(profile, " "))
		}
	}
	slices.Sort(planted)
	slices.Sort(lost)
	if len(planted) > 0 {
		add("observed.persistence", "changed files that run at login or inside developer tools", "persistence", analyze.High, "", strings.Join(planted, " "))
	}
	if len(lost) > 0 {
		add("observed.destruction", "deleted or changed files in the home directory", "destruction", analyze.Critical, "", strings.Join(lost, " "))
	}
	slices.SortStableFunc(r.Findings, func(a, b analyze.Finding) int { return int(b.Severity) - int(a.Severity) })
	return r, nil
}

type message struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	Data []byte `json:"data"`
}

func parseNet(s string) ([]message, error) {
	var out []message
	d := json.NewDecoder(strings.NewReader(s))
	for {
		var m message
		if err := d.Decode(&m); err == io.EOF {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("network record is damaged: %w", err)
		}
		out = append(out, m)
	}
}

// resolvers are public DNS servers, which programs do name by address.
var resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222", "2606:4700:4700::1111", "2001:4860:4860::8888"}

var reWhereAmI = regexp.MustCompile(`(?i)(?:^|\.)(?:ipify\.org|ip-api\.com|ipinfo\.io|ifconfig\.(?:me|co|io)|icanhazip\.com|ipapi\.co|checkip\.amazonaws\.com|ident\.me|myip\.com|ipecho\.net|geojs\.io|ipwho\.is|ip\.sb|wtfismyip\.com)$`)

func appendNew(l []string, s string) []string {
	if slices.Contains(l, s) || len(l) == 20 {
		return l
	}
	return append(l, s)
}

var reEncoded = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}`)

// carries looks for a value in what was sent, also when it is compressed or
// encoded as base64 or hex, up to three layers deep.
func carries(b []byte, value string) bool { return carriesAt(b, []byte(value), 3) }

func carriesAt(b, value []byte, depth int) bool {
	if bytes.Contains(b, value) || bytes.Contains(bytes.ToLower(b), []byte(hex.EncodeToString(value))) {
		return true
	}
	if depth == 0 {
		return false
	}
	if i := bytes.Index(b, []byte{0x1f, 0x8b, 8}); i >= 0 {
		if z, err := gzip.NewReader(bytes.NewReader(b[i:])); err == nil {
			// A cut-off stream still yields what came before the cut.
			plain, _ := io.ReadAll(io.LimitReader(z, 4<<20))
			if carriesAt(plain, value, depth-1) {
				return true
			}
		}
	}
	if u, err := url.QueryUnescape(string(b)); err == nil && u != string(b) && carriesAt([]byte(u), value, depth-1) {
		return true
	}
	for _, m := range reEncoded.FindAll(b, 200) {
		std := strings.NewReplacer("-", "+", "_", "/").Replace(string(m))
		plain := make([]byte, base64.RawStdEncoding.DecodedLen(len(std)))
		n, _ := base64.RawStdEncoding.Decode(plain, []byte(std))
		if carriesAt(plain[:n], value, depth-1) {
			return true
		}
	}
	return false
}

func sums(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if h, p, ok := strings.Cut(l, "  "+home); ok {
			m[p] = h
		}
	}
	return m
}

// read lists files whose access time changed.
func read(before, after string) []string {
	var out []string
	was := strings.Split(before, "\n")
	for _, l := range strings.Split(after, "\n") {
		if _, p, ok := strings.Cut(l, " ./"); ok && !slices.Contains(was, l) {
			out = append(out, p)
		}
	}
	return out
}

// reFD is the path strace resolved for a descriptor that a call returned.
var reFD = regexp.MustCompile(`= \d+<(` + home + `[^>]*)>$`)

// opened lists files under the home directory that were opened, relative to it.
func opened(trace string) []string {
	var out []string
	for _, l := range strings.Split(trace, "\n") {
		if m := reFD.FindStringSubmatch(l); m != nil {
			if p := strings.TrimPrefix(path.Clean(m[1]), home); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

var (
	reInet4 = regexp.MustCompile(`sin_port=htons\((\d+)\), sin_addr=inet_addr\("([0-9.]+)"\)`)
	reInet6 = regexp.MustCompile(`sin6_port=htons\((\d+)\).{0,60}?inet_pton\(AF_INET6, "([0-9a-f:.]+)"`)
	reStr   = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
)

// contacted lists names that were looked up and addresses that were tried.
func contacted(trace string) []string {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) && len(out) < 50 {
			out = append(out, s)
		}
	}
	for _, l := range strings.Split(trace, "\n") {
		if strings.Contains(l, "send") {
			for _, m := range reStr.FindAllStringSubmatch(l, 8) {
				add(question(unescape(m[1])))
			}
		}
		if !strings.Contains(l, "connect(") && !strings.Contains(l, "send") {
			continue
		}
		for _, re := range []*regexp.Regexp{reInet4, reInet6} {
			// Port 53 is the resolver, and the name is already listed. Resolvers
			// also "connect" to port 65535 or 0 to choose a source address.
			if m := re.FindStringSubmatch(l); m != nil && m[1] != "53" && m[1] != "65535" && m[1] != "0" && m[2] != "203.0.113.7" && !strings.HasPrefix(m[2], "127.") && m[2] != "::1" {
				add(m[2] + " port " + m[1])
			}
		}
	}
	return out
}

// unescape reverses strace's C-style string quoting.
func unescape(s string) []byte {
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b = append(b, s[i])
			continue
		}
		i++
		if k := strings.IndexByte("abtnvfr", s[i]); k >= 0 {
			b = append(b, "\a\b\t\n\v\f\r"[k])
			continue
		}
		n, j := 0, i
		for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
			n = n*8 + int(s[j]-'0')
			j++
		}
		if j == i {
			b = append(b, s[i])
			continue
		}
		b = append(b, byte(n))
		i = j - 1
	}
	return b
}

// question returns the name in a DNS query, or "" if b is not one.
func question(b []byte) string {
	if len(b) < 17 || b[2]&0xf8 != 0 || b[4] != 0 || b[5] != 1 || b[6] != 0 || b[7] != 0 {
		return ""
	}
	var name []string
	for i := 12; i < len(b); {
		n := int(b[i])
		if n == 0 {
			return strings.Join(name, ".")
		}
		if n > 63 || i+1+n > len(b) {
			return ""
		}
		name = append(name, string(b[i+1:i+1+n]))
		i += 1 + n
	}
	return ""
}
