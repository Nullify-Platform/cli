package lsp

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/nullify-platform/cli/internal/chat"
)

// Position is a place in a document. Line and Character count from 0, and Character counts UTF-16 code units.
type Position struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

// Range is a part of a document. End is not included.
type Range struct {
	Start Position `json:"start"`
	End   Position `json:"end"`
}

func (r Range) touches(other Range) bool {
	return !before(r.End, other.Start) && !before(other.End, r.Start)
}

func before(a, b Position) bool {
	return a.Line < b.Line || (a.Line == b.Line && a.Character < b.Character)
}

// normalizeText turns each line end that is a single CR into LF, which keeps every position. A line then ends at LF,
// as the local secrets scan reads it.
func normalizeText(s string) string {
	if !strings.Contains(s, "\r") {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c == '\r' && (i+1 == len(b) || b[i+1] != '\n') {
			b[i] = '\n'
		}
	}
	return string(b)
}

// splitLines returns the lines of a normalized text without their line ends.
func splitLines(s string) []string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		n += max(utf16.RuneLen(r), 1)
	}
	return n
}

// lineRange spans the whole lines start to end, which count from 0, without the indent of the first line. Lines
// outside the document are moved into it.
func lineRange(lines []string, start, end int) Range {
	last := len(lines) - 1
	start = min(max(start, 0), last)
	end = min(max(end, start), last)
	indent := lines[start][:len(lines[start])-len(strings.TrimLeftFunc(lines[start], unicode.IsSpace))]
	return Range{
		Start: Position{Line: start, Character: utf16Len(indent)},
		End:   Position{Line: end, Character: utf16Len(lines[end])},
	}
}

// alignLines returns, for each line of from, the same line in to, or -1 when the line was changed or removed. Lines are
// the same when only the space around them differs. It joins the lines that occur once in both texts, in order, and
// then grows from them.
func alignLines(from, to []string) []int {
	a, b := trimmed(from), trimmed(to)
	out := make([]int, len(a))
	for i := range out {
		out[i] = -1
	}

	anchors := []int{-1}
	where := []int{-1}
	for _, p := range uniquePairs(a, b) {
		anchors, where = append(anchors, p[0]), append(where, p[1])
	}
	anchors, where = append(anchors, len(a)), append(where, len(b))

	for k := 0; k+1 < len(anchors); k++ {
		i, j := anchors[k], where[k]
		if i >= 0 {
			out[i] = j
		}
		nextI, nextJ := anchors[k+1], where[k+1]
		for i+1 < nextI && j+1 < nextJ && a[i+1] == b[j+1] {
			i, j = i+1, j+1
			out[i] = j
		}
		for nextI-1 > i && nextJ-1 > j && a[nextI-1] == b[nextJ-1] {
			nextI, nextJ = nextI-1, nextJ-1
			out[nextI] = nextJ
		}
	}
	return out
}

func trimmed(lines []string) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = strings.TrimSpace(line)
	}
	return out
}

// uniquePairs returns the longest run of line pairs, in order in both texts, of lines that occur once in each.
func uniquePairs(a, b []string) [][2]int {
	type seen struct{ inA, inB, at int }
	lines := map[string]*seen{}
	for _, line := range a {
		if lines[line] == nil {
			lines[line] = &seen{}
		}
		lines[line].inA++
	}
	for j, line := range b {
		if s := lines[line]; s != nil {
			s.inB++
			s.at = j
		}
	}

	var pairs [][2]int
	for i, line := range a {
		if s := lines[line]; line != "" && s.inA == 1 && s.inB == 1 {
			pairs = append(pairs, [2]int{i, s.at})
		}
	}

	// The longest increasing subsequence by the position in b.
	var tails []int
	previous := make([]int, len(pairs))
	for i, p := range pairs {
		k, _ := slices.BinarySearchFunc(tails, p[1], func(t, at int) int { return pairs[t][1] - at })
		previous[i] = -1
		if k > 0 {
			previous[i] = tails[k-1]
		}
		if k == len(tails) {
			tails = append(tails, i)
		} else {
			tails[k] = i
		}
	}
	if len(tails) == 0 {
		return nil
	}
	out := make([][2]int, 0, len(tails))
	for i := tails[len(tails)-1]; i >= 0; i = previous[i] {
		out = append(out, pairs[i])
	}
	slices.Reverse(out)
	return out
}

// oneLine makes text from the server or a repository safe for a label of at most limit characters.
func oneLine(s string, limit int) string {
	return truncate(chat.SafeLine(s), limit)
}

func truncate(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit-1]) + "…"
}

// escapeMarkdown keeps text from the server from adding links, images, HTML or command URIs to a hover.
func escapeMarkdown(s string) string {
	var b strings.Builder
	for _, r := range chat.SafeText(s) {
		if strings.ContainsRune("\\`*_{}[]()#+-.!|<>~&:", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
