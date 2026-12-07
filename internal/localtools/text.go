package localtools

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// cleanOutput prepares command output for the model: it removes ANSI escape sequences, keeps only the last
// segment of a line that a bare carriage return rewrote, shows other control characters as \uXXXX and replaces
// invalid UTF-8.
func cleanOutput(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	s = ansi.Strip(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		if j := strings.LastIndex(strings.TrimRight(line, "\r"), "\r"); j >= 0 {
			line = line[j+1:]
		}
		lines[i] = escapeControls(strings.TrimRight(line, "\r"), false)
	}
	return strings.Join(lines, "\n")
}

// cleanFileText prepares file text for the model. It keeps escape sequences visible as \uXXXX, so the text
// still matches the file except for control characters.
func cleanFileText(s string) string {
	return escapeControls(strings.ToValidUTF8(s, "\ufffd"), false)
}

// displaySafe prepares model-written or file text for the terminal: every control, bidirectional or zero-width
// character is shown escaped, so the user sees exactly what will run or be written.
func displaySafe(s string, keepNewlines bool) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' && keepNewlines, r == '\t':
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			fmt.Fprintf(&b, `\x%02x`, r)
		case invisibleRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeControls shows control characters other than tab (and newline unless asked) as \uXXXX.
func escapeControls(s string, escapeNewlines bool) string {
	clean := true
	for _, r := range s {
		if isControl(r, escapeNewlines) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if isControl(r, escapeNewlines) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isControl(r rune, escapeNewlines bool) bool {
	if r == '\t' || (r == '\n' && !escapeNewlines) {
		return false
	}
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0)
}

// invisibleRune reports bidirectional controls and zero-width characters that can hide part of a command.
func invisibleRune(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200b, r == 0x200c, r == 0x200d, r == 0x200e, r == 0x200f, r == 0x2060, r == 0xfeff, r == 0x061c,
		r == 0x00ad, r == 0x180e:
		return true
	}
	return false
}

// cutBytes returns s cut to at most n bytes on a rune boundary.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// cutRunes returns s cut to at most n runes, with an ellipsis when it was cut.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return string(runes[:n-1]) + "…"
}

// boundOutput cuts output to the result budget and says so at the end.
func boundOutput(s string) string {
	if len(s) <= maxOutputBytes {
		return s
	}
	cut := cutBytes(s, maxOutputBytes-outputNoteReserve)
	return cut + fmt.Sprintf("\n[Output cut at %d of %d bytes.]", len(cut), len(s))
}

// countLines returns the number of lines in s, counting a last line with no newline.
func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// sizeText returns a size in bytes as whole megabytes or kilobytes, for example "5 MB" or "12 KB".
func sizeText(n int) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MB", n>>20)
	}
	return fmt.Sprintf("%d KB", n>>10)
}
