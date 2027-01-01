package ledger

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	git40   = "git:cccccccccccccccccccccccccccccccccccccccc"
	git64   = "git:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
)

func openLedger(t *testing.T) *Ledger {
	t.Helper()
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestApprovalIsPerExactDigestAndPersists(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Approve(digestA, "reviewed"); err != nil {
		t.Fatal(err)
	}
	got, err := l.Approval(digestA)
	if err != nil || got == nil || got.Digest != digestA || got.Reason != "reviewed" {
		t.Fatalf("approval for A: %+v %v", got, err)
	}
	if other, err := l.Approval(digestB); err != nil || other != nil {
		t.Fatalf("approval carried over to B: %+v %v", other, err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = reopened.Approval(digestA)
	if err != nil || got == nil || got.Digest != digestA {
		t.Fatalf("approval lost after Open: %+v %v", got, err)
	}
	if other, err := reopened.Approval(digestB); err != nil || other != nil {
		t.Fatalf("reopened ledger approved B: %+v %v", other, err)
	}
}

func TestRevokeRemovesApproval(t *testing.T) {
	l := openLedger(t)
	if err := l.Approve(digestA, "once"); err != nil {
		t.Fatal(err)
	}
	ok, err := l.Revoke(digestA)
	if err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if got, err := l.Approval(digestA); err != nil || got != nil {
		t.Fatalf("revoked approval still present: %+v %v", got, err)
	}
	ok, err = l.Revoke(digestA)
	if err != nil || ok {
		t.Fatalf("second revoke: %v %v", ok, err)
	}
}

func TestCorruptOrTruncatedStateIsNeverAnApproval(t *testing.T) {
	cases := []struct {
		name, file, body string
	}{
		{"corrupt approvals", "approvals.json", "{not json"},
		{"truncated approvals", "approvals.json", `{"` + digestA + `":{"digest":"` + digestA + `"`},
		{"approvals array", "approvals.json", `["` + digestA + `"]`},
		{"approvals string", "approvals.json", `"approved"`},
		{"empty approvals", "approvals.json", ""},
		{"corrupt events", "events.jsonl", "{not json\n"},
		{"truncated events", "events.jsonl", `{"type":"approve","digest":"` + digestA + `"`},
		{"forged approve event", "events.jsonl", `{"type":"approve","digest":"` + digestA + `","label":"` + digestA + `"}` + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := openLedger(t)
			if err := os.WriteFile(filepath.Join(l.Dir, tc.file), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := l.Approval(digestA)
			if got != nil {
				t.Fatalf("corrupt state produced an approval: %+v (err %v)", got, err)
			}
			if strings.HasPrefix(tc.file, "approvals") && err == nil {
				t.Fatal("corrupt approvals.json was treated as a successful read")
			}
			if err := l.Approve(digestB, "should fail closed"); err == nil && strings.HasPrefix(tc.file, "approvals") {
				t.Fatal("Approve overwrote unreadable approvals.json")
			}
			if got, err := l.Approval(digestA); got != nil {
				t.Fatalf("after Approve, corrupt state produced an approval: %+v %v", got, err)
			}
		})
	}
}

func TestValidDigestAndNormalize(t *testing.T) {
	hex64 := strings.Repeat("ab", 32)
	hex40 := strings.Repeat("cd", 20)
	for _, d := range []string{digestA, git40, git64} {
		if !ValidDigest(d) {
			t.Errorf("ValidDigest(%q) = false", d)
		}
		if Normalize(d) != d {
			t.Errorf("Normalize(%q) = %q", d, Normalize(d))
		}
	}
	if got := Normalize(hex64); got != "sha256:"+hex64 {
		t.Errorf("bare sha256: %q", got)
	}
	if got := Normalize(hex40); got != "git:"+hex40 {
		t.Errorf("bare git: %q", got)
	}

	traversals := []string{
		"",
		"sha256:" + strings.Repeat("a", 63),
		"sha256:" + strings.Repeat("A", 64),
		"sha256:../" + strings.Repeat("a", 61),
		"sha256:" + strings.Repeat("a", 64) + "/../x",
		"../" + digestA,
		"records/../approvals.json",
		"sha256:../../../../etc/passwd",
		"/etc/passwd",
		"git:../" + strings.Repeat("c", 37),
		"git:" + strings.Repeat("c", 39),
		"git:" + strings.Repeat("c", 41),
		digestA + "\x00",
		"sha256:" + strings.Repeat("a", 64) + "\n",
	}
	l := openLedger(t)
	for _, d := range traversals {
		if ValidDigest(d) {
			t.Errorf("ValidDigest(%q) = true", d)
		}
		if n := Normalize(d); n != d && ValidDigest(n) {
			t.Errorf("Normalize(%q) produced digest %q", d, n)
		}
		if err := l.Approve(d, "no"); err == nil {
			t.Errorf("Approve(%q) succeeded", d)
		}
		if _, err := l.Record(d); err == nil {
			t.Errorf("Record(%q) succeeded", d)
		}
		if got, err := l.Approval(d); err != nil || got != nil {
			t.Errorf("Approval(%q) = %+v %v", d, got, err)
		}
	}
}

func TestForSessionSeparation(t *testing.T) {
	events := []Event{
		{Session: "s1", Label: "one"},
		{Session: "s2", Label: "two"},
		{Session: "", Label: "shared"},
		{Session: "s1", Label: "again"},
	}
	got := ForSession(events, "s1")
	if len(got) != 3 {
		t.Fatalf("s1 saw %d events: %+v", len(got), got)
	}
	for _, e := range got {
		if e.Session == "s2" || e.Label == "two" {
			t.Fatalf("s1 saw s2 event: %+v", e)
		}
	}
	got = ForSession(events, "s2")
	if len(got) != 2 || got[0].Label != "two" || got[1].Label != "shared" {
		t.Fatalf("s2 events: %+v", got)
	}
}

func TestFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("files get their rights from the folder there")
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{l.Dir, filepath.Join(l.Dir, "records"), filepath.Join(l.Dir, "static"),
		filepath.Join(l.Dir, "quarantine"), filepath.Join(l.Dir, "tmp")} {
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %o, want 0700", d, st.Mode().Perm())
		}
	}
	if err := l.Approve(digestA, "perm"); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Event{Type: "decision", Label: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Save(Record{Time: time.Now().UTC(), Evidence: policy.Evidence{Ref: artifact.Ref{Digest: digestA, Source: "x"}},
		Decision: policy.Decision{Verdict: policy.Approved}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"approvals.json", "events.jsonl", filepath.Join("records", "sha256-"+strings.Repeat("a", 64)+".json")} {
		st, err := os.Stat(filepath.Join(l.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o, want 0600", name, st.Mode().Perm())
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	l := openLedger(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := digestA
			if i%2 == 1 {
				d = digestB
			}
			for range 8 {
				_ = l.Approve(d, "race")
				_, _ = l.Approval(d)
				_ = l.Log(Event{Type: "decision", Session: "s", Label: d, Digest: d})
				_, _ = l.Events(time.Time{})
				_, _ = l.Revoke(d)
				_, _ = l.Approval(digestA)
			}
		}(i)
	}
	wg.Wait()
	if _, err := l.Events(time.Time{}); err != nil {
		t.Fatal(err)
	}
}
