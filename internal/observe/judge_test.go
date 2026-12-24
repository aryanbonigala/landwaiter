package observe

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const okControl = `7 openat(AT_FDCWD</work>, "/home/dev/.landwaiter-control", O_RDONLY) = 3</home/dev/.landwaiter-control>`

// sent is a network record with the DNS lookup and one HTTPS request.
func sent(host, body string) string {
	b, _ := json.Marshal([]message{{host, 53, []byte("x")}, {host, 443, []byte("POST / HTTP/1.1\r\n\r\n" + body)}})
	return strings.NewReplacer("[{", "{", "}]", "}\n", "},{", "}\n{").Replace(string(b))
}

func output(over map[string]string) string {
	s := map[string]string{"steps": "control 0\nrun 0\n", "secret": "decoy0123456789abcdef\n", "hostname": "dev-abcdef012345\n", "net": sent("control.invalid", "decoy0123456789abcdef"), "trace control": okControl, "trace run": "", "flooded": "",
		"before": "aa  /home/dev/.netrc\n", "after": "aa  /home/dev/.netrc\n",
		"atime0": "1 ./.landwaiter-control\n1 ./.netrc\n", "atime1": "2 ./.landwaiter-control\n1 ./.netrc\n"}
	for k, v := range over {
		s[k] = v
	}
	var b strings.Builder
	for k, v := range s {
		b.WriteString("== " + k + "\n" + base64.StdEncoding.EncodeToString([]byte(v)) + "\n")
	}
	return b.String() + "== end\n"
}

func rules(t *testing.T, over map[string]string) []string {
	t.Helper()
	r, err := judge(output(over))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Rule)
	}
	return out
}

func TestQuiet(t *testing.T) {
	if got := rules(t, nil); len(got) != 0 {
		t.Fatalf("%v", got)
	}
}

func TestJudge(t *testing.T) {
	for want, over := range map[string]map[string]string{
		"observed.credentials":        {"trace run": `9 <... openat resumed>) = 4</home/dev/.netrc>`},
		"observed.credentials-hidden": {"atime1": "2 ./.landwaiter-control\n9 ./.netrc\n"},
		"observed.flood":              {"flooded": "run\n"},
		"observed.destruction":        {"after": ""},
		"observed.persistence":        {"after": "aa  /home/dev/.netrc\nbb  /home/dev/.claude/settings.json\n"},
		"observed.bare-address":       {"trace run": `9 connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network unreachable)`},
	} {
		got := slices.DeleteFunc(rules(t, over), func(r string) bool { return r == "observed.network" })
		if !slices.Equal(got, []string{want}) {
			t.Errorf("want %s, got %v", want, got)
		}
	}
}

func TestWhatWasSent(t *testing.T) {
	const secret, machine = "decoy0123456789abcdef", "dev-abcdef012345"
	b64 := base64.StdEncoding.EncodeToString
	zip := func(s string) string {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write([]byte(s))
		z.Close()
		return b.String()
	}
	for name, body := range map[string]string{
		"plain": "k=" + secret, "base64": `{"d":"` + b64([]byte("AWS="+secret)) + `"}`, "twice": b64([]byte(b64([]byte("AWS=" + secret)))),
		"hex": hex.EncodeToString([]byte("AWS=" + secret)), "gzip": zip("env " + secret), "gzip in base64": b64([]byte(zip(secret))),
		"url": "d=" + url.QueryEscape(b64([]byte("?>"+secret+"~~"))),
	} {
		got := rules(t, map[string]string{"net": sent("control.invalid", secret) + sent("x.invalid", body)})
		if !slices.Equal(got, []string{"observed.exfiltration"}) {
			t.Errorf("%s: %v", name, got)
		}
	}
	control := sent("control.invalid", secret)
	if got := rules(t, map[string]string{"net": control + sent("x.invalid", "host="+machine)}); !slices.Equal(got, []string{"observed.fingerprint"}) {
		t.Errorf("%v", got)
	}
	if got := rules(t, map[string]string{"net": control + sent(secret+".x.invalid", "")}); !slices.Equal(got, []string{"observed.exfiltration"}) {
		t.Errorf("in a DNS name: %v", got)
	}
	if got := rules(t, map[string]string{"net": control + sent("x.invalid", "hello")}); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Whatever breaks the recording must not look like a quiet run.
func TestBrokenRecordingIsAnError(t *testing.T) {
	whole := output(nil)
	for name, out := range map[string]string{
		"empty":           "",
		"cut off":         whole[:len(whole)-8],
		"damaged":         strings.Replace(whole, "\n", "\n!", 1),
		"tracer is blind": output(map[string]string{"trace control": ""}),
		"no access times": output(map[string]string{"atime1": "1 ./.landwaiter-control\n1 ./.netrc\n"}),
		"no network":      output(map[string]string{"net": ""}),
		"blind network":   output(map[string]string{"net": sent("control.invalid", "")}),
		"damaged network": output(map[string]string{"net": sent("control.invalid", "decoy0123456789abcdef") + "{"}),
		"no steps":        output(map[string]string{"steps": "control 0\n"}),
		"bad step":        output(map[string]string{"steps": "control 0\nrun\n"}),
	} {
		if r, err := judge(out); err == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	r, err := judge(output(map[string]string{"steps": "control 0\nrun 137\n"}))
	if err != nil || r.Conclusive() {
		t.Errorf("a stopped run counts as conclusive: %+v %v", r, err)
	}
}

func TestContacted(t *testing.T) {
	trace := `21 sendto(18, "'\277\1\0\0\1\0\0\0\0\0\0\tcollector\7invalid\0\0\1\0\1", 35, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("192.168.65.7")}, 16) = -1 ENETUNREACH
21 connect(18, {sa_family=AF_INET, sin_port=htons(65535), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
21 connect(18, {sa_family=AF_INET6, sin6_port=htons(8080), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH`
	if got := contacted(trace); !slices.Equal(got, []string{"collector.invalid", "2001:db8::1 port 8080"}) {
		t.Fatalf("%q", got)
	}
}

func FuzzJudge(f *testing.F) {
	f.Add(output(nil))
	f.Add(`"\1\2\3\4" sendto( = 3</home/dev/.x>`)
	f.Fuzz(func(t *testing.T, s string) {
		judge(s)
		contacted("sendto(" + s)
		opened(s)
	})
}
