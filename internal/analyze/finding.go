// Package analyze inspects opened artifacts with deterministic rules.
//
// It never executes, imports or renders what it inspects. Its output separates
// text that landwaiter wrote (rule IDs and titles) from text an attacker
// controls (paths and excerpts), because only the former may reach an agent.
package analyze

import (
	"strings"
	"unicode"
)

// Version identifies the rule set. Changing it invalidates cached verdicts.
const Version = "2026.12.24-1"

// Severity orders the impact of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string               { return severityNames[s] }
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
func (s *Severity) UnmarshalText(b []byte) error {
	for i, n := range severityNames {
		if n == string(b) {
			*s = Severity(i)
		}
	}
	return nil
}

// Confidence says what kind of evidence supports a finding. It is a category,
// not a probability.
type Confidence string

const (
	// Intelligence is a match in a curated malware or advisory source.
	Intelligence Confidence = "intelligence-match"
	// Structural is a fact about the artifact's bytes, such as a traversal path.
	Structural Confidence = "structural-fact"
	// Correlated is several independent suspicious capabilities in one place.
	Correlated Confidence = "correlated-heuristic"
	// Heuristic is a single pattern match.
	Heuristic Confidence = "heuristic"
)

// Finding is one piece of evidence.
type Finding struct {
	Rule       string     `json:"rule"`
	Title      string     `json:"title"` // written by landwaiter, safe to relay
	Category   string     `json:"category"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`
	Basis      string     `json:"basis"`             // "observed" or "inferred"
	Path       string     `json:"path,omitempty"`    // attacker-controlled
	Line       int        `json:"line,omitempty"`    //
	Excerpt    string     `json:"excerpt,omitempty"` // attacker-controlled
	Detector   string     `json:"detector"`
	Fix        string     `json:"remediation,omitempty"`
}

// Coverage records how much of the artifact was examined.
type Coverage struct {
	Files     int      `json:"files"`
	Inspected int      `json:"files_inspected"`
	Binaries  int      `json:"native_binaries"` // present but not analysed
	Gaps      []string `json:"gaps,omitempty"`
}

// Clean makes attacker-controlled text safe for a terminal: control, format
// and bidirectional characters become visible escapes.
func Clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			b.WriteString("…")
			break
		}
		if r == '\t' {
			r = ' '
		}
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			b.WriteString("\\u{")
			b.WriteString(strings.ToUpper(hex(r)))
			b.WriteString("}")
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

func hex(r rune) string {
	const d = "0123456789abcdef"
	if r == 0 {
		return "0"
	}
	var out []byte
	for ; r > 0; r >>= 4 {
		out = append([]byte{d[r&15]}, out...)
	}
	return string(out)
}
