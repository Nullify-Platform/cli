package scanfile

import (
	"fmt"
	"sort"
	"strings"
)

// Match is one secret in a text. It holds where the secret is, never its value. Start and End are byte offsets, and
// End is exclusive. Line is the 1-based line of Start.
type Match struct {
	RuleID string
	Line   int
	Start  int
	End    int
}

// WithheldText is what Redact puts in place of a secret.
func WithheldText(ruleID string) string {
	return fmt.Sprintf("[secret withheld: %s]", ruleID)
}

// Find returns the secrets in text, in order and without overlaps. It uses the same rules as ScanContent, with no
// path exclusions. A private key runs to its END line, or to the end of text when that line is missing.
func Find(text string) []Match {
	offsets := lineStarts(text)
	found := find(text, offsets)
	sort.SliceStable(found, func(i, j int) bool { return found[i].start < found[j].start })

	out := make([]Match, 0, len(found))
	for _, m := range found {
		end := m.end
		if m.rule.End != nil {
			end = len(text)
			if loc := m.rule.End.FindStringIndex(text[m.end:]); loc != nil {
				end = m.end + loc[1]
			}
		}
		if n := len(out); n > 0 && m.start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, end)
			continue
		}
		out = append(out, Match{RuleID: m.rule.ID, Line: lineOf(offsets, m.start) + 1, Start: m.start, End: end})
	}
	return out
}

// Redact returns text with each secret that Find finds replaced by WithheldText, and the secrets it replaced.
func Redact(text string) (string, []Match) {
	matches := Find(text)
	if len(matches) == 0 {
		return text, nil
	}

	var b strings.Builder
	last := 0
	for _, m := range matches {
		b.WriteString(text[last:m.Start])
		b.WriteString(WithheldText(m.RuleID))
		last = m.End
	}
	b.WriteString(text[last:])
	return b.String(), matches
}

// match is one rule match, with byte offsets into the whole text.
type match struct {
	rule       Rule
	start, end int
}

// find applies every rule to text. lineOffsets are the start offsets of the lines of text.
func find(text string, lineOffsets []int) []match {
	lines := make([]string, len(lineOffsets))
	lowerLines := make([]string, len(lineOffsets))
	for i, start := range lineOffsets {
		end := len(text)
		if i+1 < len(lineOffsets) {
			end = lineOffsets[i+1] - 1
		}
		lines[i] = text[start:end]
		lowerLines[i] = strings.ToLower(lines[i])
	}

	var out []match
	for _, rule := range rules() {
		segments, lowerSegments, segmentOffsets := lines, lowerLines, lineOffsets
		if rule.Multiline {
			segments, lowerSegments, segmentOffsets = []string{text}, []string{strings.ToLower(text)}, []int{0}
		}

		ruleFindings := 0
		for i, segment := range segments {
			if ruleFindings >= maxFindingsPerFileDefault {
				break
			}
			if !keywordsPresent(lowerSegments[i], rule.Keywords) {
				continue
			}
			for _, loc := range rule.Regex.FindAllStringSubmatchIndex(segment, -1) {
				startByte, endByte := secretSpan(loc)
				secret := segment[startByte:endByte]
				if isTestOrPlaceholder(secret) {
					continue
				}
				if rule.MinEntropy > 0 && !isHighConfidenceSecret(secret) && shannonEntropy(secret) < rule.MinEntropy {
					continue
				}
				out = append(out, match{rule: rule, start: startByte + segmentOffsets[i], end: endByte + segmentOffsets[i]})
				ruleFindings++
				if ruleFindings >= maxFindingsPerFileDefault {
					break
				}
			}
		}
	}
	return out
}

// lineStarts returns the byte offset of the start of each line of text.
func lineStarts(text string) []int {
	offsets := []int{0}
	for i := 0; i < len(text); i++ {
		if text[i] == '\n' {
			offsets = append(offsets, i+1)
		}
	}
	return offsets
}

// lineOf returns the 0-based line that holds byte offset pos.
func lineOf(lineOffsets []int, pos int) int {
	return sort.Search(len(lineOffsets), func(i int) bool { return lineOffsets[i] > pos }) - 1
}
