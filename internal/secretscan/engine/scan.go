// Package engine checks outgoing Git content for credential formats.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	KindCredential   = "credential"
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	maxHits          = 1024
)

var errLimit = errors.New("credential scan exceeded the per-object limit")

// Rule describes a credential format and its context requirements.
type Rule struct {
	ID, Title, SecretType, Kind, Regex, Path, Confidence, Validator string
	SecretGroup                                                     int
	Keywords, References                                            []string
	Entropy                                                         float64
	Allowlists                                                      []Allowlist
}

// Allowlist excludes a known false positive from one rule.
type Allowlist struct {
	Condition, RegexTarget string
	Regexes, StopWords     []string
}

type compiledRule struct {
	Rule
	pattern, path *regexp.Regexp
	exclude       []exclusion
}

type exclusion struct {
	full     bool
	patterns []*regexp.Regexp
	words    []string
}

// Match holds local evidence. Never transmit the matched text or value.
type Match struct {
	RuleID, Secret, Match, Checksum, File, SecretType string
	Entropy                                           float64
	StartLine, EndLine, StartColumn, EndColumn        int
	Encoded, TypeScriptReference                      bool
	// Confidence is the confidence of the rule that matched.
	Confidence string
}

// Ruleset holds the compiled credential rules.
// binaryProbe is the number of bytes that tell a binary file from text, as Git does. In a binary file only a rule with
// high confidence applies, because the other rules match random bytes.
const binaryProbe = 8000

type Ruleset struct {
	rules []compiledRule
}

// Compile validates the rule catalog before scanning any objects.
func Compile(rules []Rule) (*Ruleset, error) {
	if len(rules) == 0 {
		return nil, errors.New("empty credential catalog")
	}
	rs := &Ruleset{}
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r.ID] || r.ID == "" || r.Regex == "" || r.Kind != KindCredential {
			return nil, fmt.Errorf("invalid credential rule %q", r.ID)
		}
		seen[r.ID] = true
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", r.ID, err)
		}
		if r.SecretGroup < 0 || r.SecretGroup > re.NumSubexp() {
			return nil, fmt.Errorf("invalid capture in %s", r.ID)
		}
		switch r.Validator {
		case "", ValidatorJWT, ValidatorGitHubToken:
		default:
			return nil, fmt.Errorf("unknown validator for %s", r.ID)
		}
		c := compiledRule{Rule: r, pattern: re}
		if r.Path != "" {
			c.path, err = regexp.Compile(r.Path)
			if err != nil {
				return nil, fmt.Errorf("path for %s: %w", r.ID, err)
			}
		}
		for _, a := range r.Allowlists {
			if a.Condition != "" && a.Condition != "OR" || a.RegexTarget != "" && a.RegexTarget != "secret" && a.RegexTarget != "match" {
				return nil, fmt.Errorf("unsupported exclusion for %s", r.ID)
			}
			ex := exclusion{full: a.RegexTarget == "match", words: a.StopWords}
			for _, expr := range a.Regexes {
				pattern, err := regexp.Compile(expr)
				if err != nil {
					return nil, fmt.Errorf("exclusion for %s: %w", r.ID, err)
				}
				ex.patterns = append(ex.patterns, pattern)
			}
			c.exclude = append(c.exclude, ex)
		}
		rs.rules = append(rs.rules, c)
	}
	return rs, nil
}

func (r compiledRule) excluded(secret, match string) bool {
	for _, a := range r.exclude {
		target := secret
		if a.full {
			target = match
		}
		for _, re := range a.patterns {
			if re.MatchString(target) {
				return true
			}
		}
		for _, word := range a.words {
			if strings.Contains(strings.ToLower(secret), strings.ToLower(word)) {
				return true
			}
		}
	}
	return false
}

func (r compiledRule) applicable(path string, lower []byte) bool {
	if r.path != nil && !r.path.MatchString(path) {
		return false
	}
	for _, kw := range r.Keywords {
		if bytes.Contains(lower, []byte(strings.ToLower(kw))) {
			return true
		}
	}
	return len(r.Keywords) == 0
}

func (r compiledRule) capture(indices []int) (int, int) {
	if r.SecretGroup != 0 {
		n := 2 * r.SecretGroup
		return indices[n], indices[n+1]
	}
	for i := 2; i < len(indices); i += 2 {
		if indices[i] >= 0 && indices[i] < indices[i+1] {
			return indices[i], indices[i+1]
		}
	}
	return indices[0], indices[1]
}

func (rs *Ruleset) scan(ctx context.Context, path string, content []byte, line int, encoded bool, hits *[]Match) error {
	lower := bytes.ToLower(content)
	binary := bytes.IndexByte(content[:min(len(content), binaryProbe)], 0) >= 0
	for _, r := range rs.rules {
		if binary && r.Confidence != ConfidenceHigh {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !r.applicable(path, lower) {
			continue
		}
		matches := r.pattern.FindAllSubmatchIndex(content, maxHits+1)
		if len(matches) > maxHits {
			return errLimit
		}
		prev, number := 0, line
		for _, idx := range matches {
			start, end := r.capture(idx)
			if start < 0 || end <= start {
				continue
			}
			secret, full := string(content[start:end]), string(content[idx[0]:idx[1]])
			entropy := shannonEntropy(secret)
			if r.Entropy > 0 && entropy <= r.Entropy || r.excluded(secret, full) {
				continue
			}
			checksum := ChecksumInapplicable
			switch r.Validator {
			case ValidatorGitHubToken:
				checksum = githubTokenCRC(secret)
			case ValidatorJWT:
				checksum = jwtStructural(secret)
			}
			if len(*hits) >= maxHits {
				return errLimit
			}
			if !encoded {
				number += bytes.Count(content[prev:start], []byte{'\n'})
				prev = start
			}
			hit := Match{RuleID: r.ID, File: path, SecretType: r.SecretType, Secret: secret, Match: full, Checksum: checksum, Entropy: entropy, Encoded: encoded, Confidence: r.Confidence}
			if !encoded && r.ID == "generic-credential-assignment" && entropy < 4.15 {
				hit.TypeScriptReference = typeScriptReference(path, content, start, end)
			}
			hit.setLocation(content, start, end, number)
			*hits = append(*hits, hit)
		}
	}
	return nil
}

// ScanContext inspects raw content and two levels of encoded values.
func (rs *Ruleset) ScanContext(ctx context.Context, path string, content []byte) ([]Match, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var hits []Match
	if err := rs.scan(ctx, path, content, 1, false, &hits); err != nil {
		return nil, err
	}
	budget := maxHits
	if err := rs.decode(ctx, path, content, 1, 2, &budget, &hits); err != nil {
		return nil, err
	}
	return hits, nil
}

func (m *Match) setLocation(raw []byte, start, end, line int) {
	m.StartLine = line
	m.EndLine = line + bytes.Count(raw[start:end-1], []byte{'\n'})
	m.StartColumn = start - bytes.LastIndexByte(raw[:start], '\n')
	m.EndColumn = end - 1 - bytes.LastIndexByte(raw[:end-1], '\n')
}
