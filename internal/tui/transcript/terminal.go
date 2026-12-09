package transcript

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/chat"
)

// numericReference matches an HTML numeric character reference. The markdown renderer decodes these in text and in
// code, and it accepts them without the closing semicolon.
var numericReference = regexp.MustCompile(`&#([xX][0-9a-fA-F]+|[0-9]+);?`)

// dropControlReferences removes the numeric character references that decode to a control character, so the
// markdown renderer cannot turn them into escape sequences.
func dropControlReferences(markdown string) string {
	return numericReference.ReplaceAllStringFunc(markdown, func(ref string) string {
		digits := strings.TrimSuffix(strings.TrimPrefix(ref, "&#"), ";")
		base := 10
		if hex, ok := strings.CutPrefix(strings.ToLower(digits), "x"); ok {
			digits, base = hex, 16
		}
		n, err := strconv.ParseUint(digits, base, 32)
		if err != nil || !chat.IsUnsafeRune(rune(n)) {
			return ref
		}
		return ""
	})
}

// terminalSafe returns rendered markdown with only the parts that are safe to write to a terminal: text, newlines,
// tabs, SGR colour sequences and OSC 8 links to http and https targets. It removes every other escape sequence and
// control character.
func terminalSafe(s string) string {
	s = strings.ToValidUTF8(s, "�")

	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == ansiESC {
			seq := escapeSequence(s[i:])
			if isColour(seq) || isWebLink(seq) {
				b.WriteString(seq)
			}
			i += len(seq)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if !chat.IsUnsafeRune(r) {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

const (
	ansiESC = 0x1b
	ansiBEL = 0x07
)

// escapeSequence returns the escape sequence at the start of s, which starts with ESC. An unterminated control
// string runs to the end of s.
func escapeSequence(s string) string {
	if len(s) < 2 {
		return s
	}
	switch s[1] {
	case '[':
		j := 2
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
			j++
		}
		return s[:j]
	case ']', 'P', 'X', '^', '_':
		for j := 2; j < len(s); j++ {
			switch {
			case s[j] == ansiBEL:
				return s[:j+1]
			case s[j] == ansiESC && j+1 < len(s) && s[j+1] == '\\':
				return s[:j+2]
			case s[j] == ansiESC:
				return s[:j]
			}
		}
		return s
	default:
		return s[:2]
	}
}

// isColour reports whether seq is an SGR sequence, which only sets colours and text styles.
func isColour(seq string) bool {
	params, ok := strings.CutPrefix(seq, "\x1b[")
	if !ok {
		return false
	}
	params, ok = strings.CutSuffix(params, "m")
	return ok && strings.Trim(params, "0123456789;:") == ""
}

// isWebLink reports whether seq is an OSC 8 hyperlink to an http or https target, or the OSC 8 sequence that ends a
// link.
func isWebLink(seq string) bool {
	payload, ok := strings.CutPrefix(seq, "\x1b]8;")
	if !ok {
		return false
	}
	if p, ok := strings.CutSuffix(payload, "\a"); ok {
		payload = p
	} else if p, ok := strings.CutSuffix(payload, "\x1b\\"); ok {
		payload = p
	} else {
		return false
	}
	_, target, ok := strings.Cut(payload, ";")
	if !ok {
		return false
	}
	lower := strings.ToLower(target)
	return target == "" || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")
}
