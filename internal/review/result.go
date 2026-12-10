package review

import (
	"fmt"
	"slices"
	"strings"
)

// Result is a finished review.
type Result struct {
	Repo      string
	Branch    string
	Base      string
	Head      string
	MergeBase string
	Findings  []Finding
	// LocalSecrets are the hits of the local secrets scanner on added lines.
	LocalSecrets []SecretHit
	Summary      string
	NotChecked   string
	// Finished is set when the agent called review_finish.
	Finished bool
}

// FailOn values, from the strictest.
const (
	FailOnLow      = "low"
	FailOnMedium   = "medium"
	FailOnHigh     = "high"
	FailOnCritical = "critical"
	FailOnNone     = "none"
)

// Policy decides which findings block.
type Policy struct {
	// FailOn is critical, high, medium, low or none. Empty means high.
	FailOn string
}

// ParseFailOn checks a --fail-on value and returns it in lower case.
func ParseFailOn(s string) (string, error) {
	v := strings.ToLower(s)
	if v == FailOnNone || slices.Contains(severities, strings.ToUpper(v)) {
		return v, nil
	}
	return "", fmt.Errorf("%w %q: use critical, high, medium, low or none", ErrUnknownFailOn, s)
}

// Blocks reports whether f blocks under p: its severity is at or above FailOn and its confidence is MEDIUM or HIGH.
// A finding at LOW confidence is reported but never blocks.
func (p Policy) Blocks(f Finding) bool {
	threshold := p.threshold()
	if threshold < 0 || f.Confidence == "LOW" || !slices.Contains(confidences, f.Confidence) {
		return false
	}
	rank := slices.Index(severities, f.Severity)
	return rank >= 0 && rank <= threshold
}

// threshold is the index in severities of the lowest severity that blocks, or -1 when nothing blocks. An unknown
// FailOn blocks at high.
func (p Policy) threshold() int {
	switch strings.ToLower(p.FailOn) {
	case FailOnNone:
		return -1
	case FailOnCritical:
		return 0
	case FailOnMedium:
		return 2
	case FailOnLow:
		return 3
	default:
		return 1
	}
}

// ExitCode returns 0 when nothing blocks and 1 when a finding blocks. A local secrets scanner hit on an added line
// always blocks, unless FailOn is none, because it is a scanner result, not model output.
func ExitCode(r Result, p Policy) int {
	if p.threshold() < 0 {
		return 0
	}
	if len(r.LocalSecrets) > 0 {
		return 1
	}
	for _, f := range r.Findings {
		if p.Blocks(f) {
			return 1
		}
	}
	return 0
}
