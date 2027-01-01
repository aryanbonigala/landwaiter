// Package ledger stores decisions, approvals and quarantined evidence.
package ledger

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/aryanbonigala/landwaiter/internal/private"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/policy"
)

// Record is one investigated artifact.
type Record struct {
	Time     time.Time       `json:"time"`
	Session  string          `json:"session,omitempty"`
	Decision policy.Decision `json:"decision"`
	Evidence policy.Evidence `json:"evidence"`
	Millis   int64           `json:"duration_ms"`
	Cached   bool            `json:"static_result_cached,omitempty"`
}

// Results of a sandbox run. They describe what was seen and decide nothing.
const (
	Suspicious   policy.Verdict = "SUSPICIOUS"
	NothingSeen  policy.Verdict = "NOTHING_SEEN"
	Inconclusive policy.Verdict = "INCONCLUSIVE"
)

// Event is one line of the append-only log.
type Event struct {
	Time    time.Time      `json:"time"`
	Session string         `json:"session,omitempty"`
	Type    string         `json:"type"` // decision, tunnel, refused, approve, recheck, observing, observe
	Verdict policy.Verdict `json:"verdict,omitempty"`
	Label   string         `json:"label"`
	Digest  string         `json:"digest,omitempty"`
	Reasons []string       `json:"reasons,omitempty"`
	// Warnings are facts the agent should know about an approved artifact.
	Warnings []string `json:"warnings,omitempty"`
}

// Ledger is a directory of plain JSON files.
type Ledger struct {
	Dir string
	mu  sync.Mutex
}

// Open creates the ledger directories.
func Open(dir string) (*Ledger, error) {
	for _, d := range []string{"records", "static", "quarantine", "tmp"} {
		if err := private.MkdirAll(filepath.Join(dir, d)); err != nil {
			return nil, err
		}
	}
	return &Ledger{Dir: dir}, nil
}

var reDigest = regexp.MustCompile(`^(?:sha256:[0-9a-f]{64}|git:[0-9a-f]{40}(?:[0-9a-f]{24})?)$`)

// ValidDigest reports whether d is a well-formed artifact digest.
func ValidDigest(d string) bool { return reDigest.MatchString(d) }

// Normalize accepts a digest without its prefix, which people and agents drop.
func Normalize(d string) string {
	switch {
	case ValidDigest(d):
		return d
	case ValidDigest("git:" + d):
		// 64 hex digits could be either; files are far more common.
		if len(d) == 64 {
			return "sha256:" + d
		}
		return "git:" + d
	}
	return d
}

func fileName(digest string) string { return strings.Replace(digest, ":", "-", 1) + ".json" }

// Log appends an event.
func (l *Ledger) Log(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(l.Dir, "events.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// Events returns logged events since t.
func (l *Ledger) Events(since time.Time) ([]Event, error) {
	f, err := os.Open(filepath.Join(l.Dir, "events.jsonl"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Event
	s := bufio.NewScanner(f)
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		var e Event
		if json.Unmarshal(s.Bytes(), &e) == nil && !e.Time.Before(since) {
			out = append(out, e)
		}
	}
	return out, s.Err()
}

// ForSession keeps events that belong to id or carry no label.
func ForSession(events []Event, id string) []Event {
	var out []Event
	for _, e := range events {
		if e.Session == "" || e.Session == id {
			out = append(out, e)
		}
	}
	return out
}

// Save stores a full record and logs its decision.
func (l *Ledger) Save(r Record) error {
	if err := l.write(filepath.Join("records", fileName(r.Evidence.Ref.Digest)), r); err != nil {
		return err
	}
	var warn []string
	for _, f := range r.Evidence.Static.Findings {
		if f.Category == "prompt-injection" && f.Severity >= analyze.Medium && !slices.Contains(warn, f.Title) {
			warn = append(warn, f.Title)
		}
	}
	return l.Log(Event{Time: r.Time, Session: r.Session, Type: "decision", Verdict: r.Decision.Verdict, Label: r.Evidence.Ref.Label(),
		Digest: r.Evidence.Ref.Digest, Reasons: r.Decision.Reasons, Warnings: warn})
}

// Record loads the latest record for a digest.
func (l *Ledger) Record(digest string) (*Record, error) {
	if !ValidDigest(digest) {
		return nil, fmt.Errorf("%q is not an artifact digest", digest)
	}
	var r Record
	return &r, l.read(filepath.Join("records", fileName(digest)), &r)
}

type staticEntry struct {
	Rules  string         `json:"rules"`
	Label  string         `json:"label"`
	Opaque bool           `json:"opaque"`
	Result analyze.Result `json:"result"`
}

// Static returns a cached analysis if the same rules produced it for the same
// bytes and identity.
func (l *Ledger) Static(digest, label string) (analyze.Result, bool, bool) {
	var e staticEntry
	if l.read(filepath.Join("static", fileName(digest)), &e) != nil || e.Rules != analyze.Version || e.Label != label {
		return analyze.Result{}, false, false
	}
	return e.Result, e.Opaque, true
}

// SaveStatic caches a completed analysis.
func (l *Ledger) SaveStatic(digest, label string, r analyze.Result, opaque bool) error {
	return l.write(filepath.Join("static", fileName(digest)), staticEntry{analyze.Version, label, opaque, r})
}

// Approve records the user's decision for exact bytes.
func (l *Ledger) Approve(digest, reason string) error {
	if !ValidDigest(digest) {
		return fmt.Errorf("%q is not an artifact digest", digest)
	}
	l.mu.Lock()
	m := map[string]policy.HumanDecision{}
	err := l.read("approvals.json", &m)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		m[digest] = policy.HumanDecision{Digest: digest, When: time.Now().UTC().Format(time.RFC3339), Reason: reason}
		err = l.write("approvals.json", m)
	}
	l.mu.Unlock()
	if err != nil {
		return err
	}
	return l.Log(Event{Type: "approve", Label: digest, Digest: digest})
}

// Revoke removes an approval and reports whether there was one.
func (l *Ledger) Revoke(digest string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := map[string]policy.HumanDecision{}
	if err := l.read("approvals.json", &m); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	_, ok := m[digest]
	delete(m, digest)
	return ok, l.write("approvals.json", m)
}

// Approval returns the user's decision for a digest, if any.
func (l *Ledger) Approval(digest string) (*policy.HumanDecision, error) {
	m := map[string]policy.HumanDecision{}
	err := l.read("approvals.json", &m)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if d, ok := m[digest]; ok {
		return &d, nil
	}
	return nil, nil
}

func (l *Ledger) read(name string, v any) error {
	b, err := os.ReadFile(filepath.Join(l.Dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (l *Ledger) write(name string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Join(l.Dir, "tmp"), "w-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(l.Dir, name))
}
