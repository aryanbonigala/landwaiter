// Package policy turns evidence into a verdict with fixed rules.
//
// No model output, score or average takes part: the worst single fact decides.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/aryanbonigala/landwaiter/internal/analyze"
	"github.com/aryanbonigala/landwaiter/internal/artifact"
	"github.com/aryanbonigala/landwaiter/internal/intel"
)

// Verdict is the outcome of an investigation.
type Verdict string

const (
	Approved Verdict = "APPROVED"
	Review   Verdict = "REVIEW_REQUIRED"
	Blocked  Verdict = "BLOCKED"
	Failed   Verdict = "ANALYSIS_FAILED"
)

// Policy is the user's configuration. Unknown fields are rejected so that a
// typo cannot silently weaken it.
type Policy struct {
	// TrustedSources are "host/path" prefixes that are passed through without
	// inspection, such as "github.com/your-name/".
	TrustedSources []string `json:"trusted_sources"`
	// InspectHosts are extra hosts whose downloads are inspected.
	InspectHosts []string `json:"inspect_hosts"`
	// EgressAllow are hosts an enforced agent may reach without inspection,
	// such as its model provider. Ignored in managed mode.
	EgressAllow []string `json:"egress_allow"`
	// IntelRequired makes an unavailable intelligence service a failed check.
	IntelRequired bool `json:"intel_required"`
	// FreshHours is the age below which a release that runs code during
	// installation needs review. Zero disables the check.
	FreshHours int `json:"fresh_hours"`
	// ReviewVulnerable sends versions with any known advisory to review.
	ReviewVulnerable bool `json:"review_vulnerable"`
	// MaxGitTips bounds how many branch and tag tips one fetch may request.
	MaxGitTips int `json:"max_git_tips"`
	// Recheck looks up previously given packages in the background in managed
	// mode. Default true. Ignored in enforced mode.
	Recheck bool `json:"recheck"`
	// Observe runs downloads that need review in a sandbox, in managed mode.
	// Default false, because it executes them. Ignored in enforced mode.
	Observe bool `json:"observe"`
	// ObserveInstalls holds an otherwise approved download that runs code during
	// installation until it has been run in a sandbox, in managed mode. Default
	// false. Ignored in enforced mode.
	ObserveInstalls bool `json:"observe_installs"`
	// UpdateAfterDays is how long a release of landwaiter has to be public before
	// the managed gateway installs it. Default 7. Zero turns updates off.
	UpdateAfterDays int `json:"update_after_days"`
}

// Default is used when no policy file exists.
func Default() Policy {
	return Policy{IntelRequired: true, FreshHours: 48, MaxGitTips: 64, Recheck: true, UpdateAfterDays: 7}
}

// Load reads a policy file. A missing file means Default. A file that cannot
// be understood is an error, never a fallback.
func Load(path string) (Policy, error) {
	p := Default()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("policy %s: %w", path, err)
	}
	if p.UpdateAfterDays < 0 || p.UpdateAfterDays > 365 {
		return p, fmt.Errorf("policy %s: update_after_days must be between 0 and 365", path)
	}
	for _, s := range p.TrustedSources {
		if host, rest, ok := strings.Cut(s, "/"); !ok || rest == "" || !strings.Contains(host, ".") || !strings.HasSuffix(s, "/") {
			return p, fmt.Errorf("policy %s: trusted source %q must look like \"github.com/owner/\"", path, s)
		}
	}
	return p, nil
}

// Trusts reports whether host+path is under a trusted source.
func (p Policy) Trusts(host, path string) bool {
	s := strings.ToLower(host + path)
	if strings.Contains(s, "/../") || strings.Contains(s, "//") || strings.Contains(s, "%") {
		return false
	}
	return slices.ContainsFunc(p.TrustedSources, func(t string) bool { return strings.HasPrefix(s, strings.ToLower(t)) })
}

// Evidence is everything known about an artifact.
type Evidence struct {
	Ref    artifact.Ref   `json:"artifact"`
	Static analyze.Result `json:"static"`
	Intel  *intel.Report  `json:"intelligence,omitempty"`
	// Observed is what it did in a sandbox before it was approved.
	Observed []analyze.Finding `json:"observed,omitempty"`
	Failures []string          `json:"failures,omitempty"` // required checks that did not complete
	Opaque   bool              `json:"opaque,omitempty"`
	AgeHours float64           `json:"age_hours,omitempty"` // zero if unknown
	Human    *HumanDecision    `json:"human_decision,omitempty"`
	Skipped  []string          `json:"not_performed"` // checks this version does not do
}

// HumanDecision is an approval recorded by the user for exact bytes.
type HumanDecision struct {
	Digest string `json:"digest"`
	When   string `json:"when"`
	Reason string `json:"reason,omitempty"`
}

// Decision is a verdict and why. Reasons contain only text written by
// landwaiter, never text from the artifact.
type Decision struct {
	Verdict Verdict  `json:"verdict"`
	Reasons []string `json:"reasons"`
}

// Evaluate applies the policy. Order matters: known malware cannot be
// overridden, and nothing an artifact contains can lower a verdict.
func (p Policy) Evaluate(ev Evidence) Decision {
	if ev.Intel != nil && len(ev.Intel.Malicious) > 0 {
		return Decision{Blocked, []string{"known malicious package: " + strings.Join(ev.Intel.Malicious, ", ") + " (" + ev.Intel.Source + ")"}}
	}
	if ev.Human != nil && ev.Human.Digest == ev.Ref.Digest {
		return Decision{Approved, []string{"approved by the user for this exact digest"}}
	}
	var block, review []string
	for _, f := range ev.Static.Findings {
		switch {
		case f.Severity >= analyze.Critical:
			block = append(block, f.Title)
		case f.Severity >= analyze.High:
			review = append(review, f.Title)
		}
	}
	for _, f := range ev.Observed {
		why := "when run in a sandbox, it " + f.Title
		switch {
		case f.Severity >= analyze.Critical:
			block = append(block, why)
		case f.Severity >= analyze.High:
			review = append(review, why)
		}
	}
	if len(block) > 0 {
		return Decision{Blocked, dedupe(block)}
	}
	if len(ev.Failures) > 0 {
		return Decision{Failed, dedupe(ev.Failures)}
	}
	if ev.Opaque {
		review = append(review, "native program or unsupported container: its contents cannot be assessed statically")
	}
	if p.FreshHours > 0 && ev.AgeHours > 0 && ev.AgeHours < float64(p.FreshHours) && ev.Static.RunsOnInstall && ev.Ref.Kind != artifact.File && ev.Ref.Kind != artifact.Git {
		review = append(review, fmt.Sprintf("published less than %d hours ago and runs code during installation", p.FreshHours))
	}
	if p.ReviewVulnerable && ev.Intel != nil && len(ev.Intel.Advisory) > 0 {
		review = append(review, "version has known vulnerabilities")
	}
	if len(review) > 0 {
		return Decision{Review, dedupe(review)}
	}
	return Decision{Approved, []string{"required checks completed and found nothing that the policy blocks"}}
}

func dedupe(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}
