package scanfile

import (
	"fmt"
	"regexp"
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
// path exclusions. A private key runs to its END line, or to the end of text when that line is missing. An END line
// with no BEGIN line before it, as in a part of a key file, closes a key that starts at the first of the lines with
// text above it.
func Find(text string) []Match {
	offsets := lineStarts(text)
	var spans []match
	for _, m := range find(text, offsets, 0) {
		if m.rule.End != nil {
			end := len(text)
			if loc := m.rule.End.FindStringIndex(text[m.end:]); loc != nil {
				end = m.end + loc[1]
			}
			m.end = end
		}
		spans = append(spans, m)
	}
	spans = append(spans, headlessBlocks(text, offsets, spans)...)
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	out := make([]Match, 0, len(spans))
	for _, m := range spans {
		if n := len(out); n > 0 && m.start < out[n-1].End {
			out[n-1].End = max(out[n-1].End, m.end)
			continue
		}
		out = append(out, Match{RuleID: m.rule.ID, Line: lineOf(offsets, m.start) + 1, Start: m.start, End: m.end})
	}
	return out
}

// headlessBlocks returns a secret for each END line of a rule with an End that no span in found covers and that comes
// right after lines of key body, as in a part of a key file. The secret starts at the first of those lines. A line
// prefix that a tool adds, such as a line number, stays outside it.
func headlessBlocks(text string, lineOffsets []int, found []match) []match {
	var out []match
	for _, rule := range rules() {
		if rule.End == nil {
			continue
		}
		for _, loc := range rule.End.FindAllStringIndex(text, -1) {
			if covered(found, loc[0]) {
				continue
			}
			line := lineOf(lineOffsets, loc[0])
			start, long := -1, false
			for line > 0 {
				prev := text[lineOffsets[line-1] : lineOffsets[line]-1]
				body, size := keyBody(prev)
				if body < 0 {
					break
				}
				line--
				start, long = lineOffsets[line]+body, long || size >= minKeyBodyLine
			}
			if long {
				out = append(out, match{rule: rule, start: start, end: loc[1]})
			}
		}
	}
	return out
}

// toolLinePrefixes are prefixes that a tool adds to a line of a file: a read line number, a grep "path:line:" or
// "path-line-" (the path may hold spaces), a single-file grep "line:" or "line-", and a diff marker. keyBody tries the
// line without a prefix first, because "+" is also a base64 character.
var toolLinePrefixes = []*regexp.Regexp{
	regexp.MustCompile(`^\s*\d+\t`),
	regexp.MustCompile(`^.+?[:-]\d+[:-]`),
	regexp.MustCompile(`^\d+[:-]`),
	regexp.MustCompile(`^[+\- ]`),
}

// keyBodyLine is the text of a line of a PEM key body: base64, alone or in a quoted string with a literal \n and a
// trailing comma, "+" or backslash, as in code, JSON and YAML; or a header such as Proc-Type and DEK-Info. The
// submatch is the base64.
var keyBodyLine = regexp.MustCompile(`^\s*(?:["'\x60]?([A-Za-z0-9+/]+={0,2})(?:\\n)?["'\x60]?\s*[,+\\]?|Proc-Type:.*|DEK-Info:.*)\s*\r?$`)

// minKeyBodyLine is the length of the longest base64 line that a run of lines must have to count as a key body. PEM
// lines are 64 characters.
const minKeyBodyLine = 40

// keyBody returns the offset in line where the key body starts and the length of its base64, or -1 when the line
// holds no key body.
func keyBody(line string) (int, int) {
	if m := keyBodyLine.FindStringSubmatch(line); m != nil {
		return len(line) - len(strings.TrimLeft(line, " \t")), len(m[1])
	}
	for _, prefix := range toolLinePrefixes {
		cut := len(prefix.FindString(line))
		if cut == 0 {
			continue
		}
		if m := keyBodyLine.FindStringSubmatch(line[cut:]); m != nil {
			rest := line[cut:]
			return cut + len(rest) - len(strings.TrimLeft(rest, " \t")), len(m[1])
		}
	}
	return -1, 0
}

func covered(spans []match, pos int) bool {
	for _, s := range spans {
		if s.start <= pos && pos < s.end {
			return true
		}
	}
	return false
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

// find applies every rule to text. lineOffsets are the start offsets of the lines of text. perRule is the most
// matches of one rule that it returns; zero means no limit, so that Redact withholds every secret.
func find(text string, lineOffsets []int, perRule int) []match {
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
			if perRule > 0 && ruleFindings >= perRule {
				break
			}
			if !keywordsPresent(lowerSegments[i], rule.Keywords) {
				continue
			}
			for _, span := range ruleSpans(rule, segment) {
				out = append(out, match{rule: rule, start: span[0] + segmentOffsets[i], end: span[1] + segmentOffsets[i]})
				ruleFindings++
				if perRule > 0 && ruleFindings >= perRule {
					break
				}
			}
		}
	}
	return out
}

// ruleSpans returns the byte spans of the secrets that rule finds in text, without test values, placeholders and
// values with too little entropy.
func ruleSpans(rule Rule, text string) [][2]int {
	var out [][2]int
	for _, loc := range rule.Regex.FindAllStringSubmatchIndex(text, -1) {
		start, end := secretSpan(loc)
		secret := text[start:end]
		if isTestOrPlaceholder(secret) {
			continue
		}
		if rule.MinEntropy > 0 && !isHighConfidenceSecret(secret) && shannonEntropy(secret) < rule.MinEntropy {
			continue
		}
		out = append(out, [2]int{start, end})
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

// blockTailBytes is how much of the text before a line Blocks keeps for a rule whose match runs over more than one
// line. It is more than the reach of those rules.
const blockTailBytes = 128

// Blocks follows the lines of a text in order and finds the lines inside a secret that runs over more than one line,
// such as the body of a private key, or a key whose keyword is on an earlier line. A tool that shows only some lines
// of a file gives Blocks every line from the start, so such a secret is withheld also when its first line is not
// shown. The zero value is ready to use.
type Blocks struct {
	open *Rule
	tail string
}

// Line takes the next line of the text and returns the rule of the secret that holds it, or "" when no such secret
// holds it.
func (b *Blocks) Line(line string) string {
	tail := b.tail
	b.tail = tail + "\n" + line
	b.tail = b.tail[max(0, len(b.tail)-blockTailBytes):]

	if b.open != nil {
		rule := b.open
		if rule.End.MatchString(line) {
			b.open = nil
		}
		return rule.ID
	}

	lower := ""
	for _, rule := range rules() {
		switch {
		case rule.End != nil && strings.Contains(line, "-----"):
			if lower == "" {
				lower = strings.ToLower(line)
			}
			if !keywordsPresent(lower, rule.Keywords) {
				continue
			}
			loc := rule.Regex.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if !rule.End.MatchString(line[loc[1]:]) {
				b.open = &rule
			}
			return rule.ID
		case rule.Multiline:
			text := tail + "\n" + line
			if !keywordsPresent(strings.ToLower(text), rule.Keywords) {
				continue
			}
			for _, span := range ruleSpans(rule, text) {
				if span[1] > len(tail)+1 {
					return rule.ID
				}
			}
		}
	}
	return ""
}
