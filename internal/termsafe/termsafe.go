package termsafe

import (
	"strings"
	"unicode/utf8"
)

const (
	esc = 0x1b
	bel = 0x07
	del = 0x7f
)

// Sanitize returns s with every control sequence removed, except SGR
// sequences (CSI with only digits, ";" and ":" as parameters, ending in "m"),
// newlines and tabs. It also removes C1 controls, OSC, DCS, SOS, PM and APC
// strings, other escape sequences and bidirectional override characters.
// Invalid UTF-8 becomes U+FFFD.
func Sanitize(s string) string {
	return clean(s, true)
}

// Plain returns s as Sanitize does, but it also removes SGR sequences. Use it
// for text that a layout measures.
func Plain(s string) string {
	return clean(s, false)
}

// Line returns Plain(s) on one line: newlines and tabs become spaces.
func Line(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, Plain(s))
}

func clean(s string, keepSGR bool) string {
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		c := s[i]
		if c == esc {
			i = escape(s, i, keepSGR, &b)
			continue
		}
		if c < 0x80 {
			if c == '\n' || c == '\t' || (c >= 0x20 && c != del) {
				b.WriteByte(c)
			}
			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			b.WriteRune(utf8.RuneError)
		case r == 0x9b:
			i = csiEnd(s, i+size)
			continue
		case r == 0x90 || r == 0x9d || r == 0x98 || r == 0x9e || r == 0x9f:
			i = stringEnd(s, i+size)
			continue
		case r >= 0x80 && r <= 0x9f:
		case bidi(r):
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

func escape(s string, i int, keepSGR bool, b *strings.Builder) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[':
		end := csiEnd(s, i+2)
		if keepSGR && sgr(s[i+2:end]) {
			b.WriteString(s[i:end])
		}
		return end
	case ']', 'P', 'X', '^', '_':
		return stringEnd(s, i+2)
	}

	j := i + 1
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
		j++
	}
	if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
		return j + 1
	}
	return j
}

func csiEnd(s string, i int) int {
	for i < len(s) {
		c := s[i]
		switch {
		case c >= 0x40 && c <= 0x7e:
			return i + 1
		case c >= 0x20 && c <= 0x3f:
			i++
		default:
			return i
		}
	}
	return i
}

func sgr(body string) bool {
	if body == "" || body[len(body)-1] != 'm' {
		return false
	}
	for i := 0; i < len(body)-1; i++ {
		c := body[i]
		if (c < '0' || c > '9') && c != ';' && c != ':' {
			return false
		}
	}
	return true
}

func stringEnd(s string, i int) int {
	for i < len(s) {
		switch {
		case s[i] == bel:
			return i + 1
		case s[i] == esc && i+1 < len(s) && s[i+1] == '\\':
			return i + 2
		case s[i] == esc:
			return i
		case strings.HasPrefix(s[i:], "\u009c"):
			return i + len("\u009c")
		}
		i++
	}
	return i
}

func bidi(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x200e || r == 0x200f || r == 0x061c:
		return true
	}
	return false
}
