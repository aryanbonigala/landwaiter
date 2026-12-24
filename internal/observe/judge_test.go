package observe

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

const okControl = `7 openat(AT_FDCWD</work>, "/home/dev/.landwaiter-control", O_RDONLY) = 3</home/dev/.landwaiter-control>`

func output(over map[string]string) string {
	s := map[string]string{"steps": "control 0\nrun 0\n", "trace control": okControl, "trace run": "", "flooded": "",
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
		"observed.network":            {"trace run": `9 connect(3<TCP:[1]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH (Network unreachable)`},
	} {
		if got := rules(t, over); !slices.Equal(got, []string{want}) {
			t.Errorf("want %s, got %v", want, got)
		}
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
