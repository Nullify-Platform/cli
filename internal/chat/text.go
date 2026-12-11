package chat

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// SafeText returns s ready to write to a terminal. It removes ANSI escape sequences (CSI, OSC, DCS and the others),
// C0 and C1 control characters except newline and tab, DEL, the Unicode bidirectional controls and the invisible
// characters that can hide text, and it replaces invalid UTF-8. Every string from the server goes through SafeText before the CLI shows it.
func SafeText(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = ansi.Strip(s)

	return strings.Map(func(r rune) rune {
		if IsUnsafeRune(r) {
			return -1
		}
		return r
	}, s)
}

// IsUnsafeRune reports whether r is a character that SafeText removes: a C0 or C1 control character other than
// newline and tab, DEL, a Unicode bidirectional control or an invisible character.
func IsUnsafeRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	default:
		return isBidiControl(r) || isInvisible(r)
	}
}

// SafeLine returns SafeText(s) with newlines and tabs replaced by spaces, for one-line display.
func SafeLine(s string) string {
	s = SafeText(s)
	s = strings.ReplaceAll(s, "\t", " ")
	return strings.Join(strings.Fields(s), " ")
}

func isBidiControl(r rune) bool {
	switch {
	case r == 0x061c, r == 0x200e, r == 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	default:
		return false
	}
}

// isInvisible reports the zero-width and format characters, the line and paragraph separators and the tag
// characters, which a terminal shows as nothing or which can hide text from the reader.
func isInvisible(r rune) bool {
	switch {
	case r == 0x00ad, r == 0x180e, r == 0x2060, r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200d:
		return true
	case r == 0x2028, r == 0x2029:
		return true
	case r >= 0x2061 && r <= 0x2064:
		return true
	case r >= 0xe0000 && r <= 0xe007f:
		return true
	default:
		return false
	}
}
