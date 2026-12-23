package termsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Visible returns s with every character that a terminal does not show as
// itself written as an escape, such as \x1b or \u202e. Newlines stay. Use it
// for text that a person approves: it hides nothing, where Plain removes.
func Visible(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n' || shown(r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteString(escapeRune(r, `\U%08x`))
		}
		i += size
	}
	return b.String()
}

// JSON returns the JSON document doc with every character outside ASCII that
// a terminal does not show as itself written as a \u escape. The document has
// the same value and is safe to write to a terminal.
func JSON(doc []byte) []byte {
	var b strings.Builder
	b.Grow(len(doc))

	for _, r := range string(doc) {
		if hidden(r) {
			b.WriteString(escapeRune(r, ""))
			continue
		}
		b.WriteRune(r)
	}
	return []byte(b.String())
}

// YAML is JSON for a YAML document. Each text for which Hides is true must be
// in double quotes, because only those take an escape.
func YAML(doc []byte) []byte {
	var b strings.Builder
	b.Grow(len(doc))

	for _, r := range string(doc) {
		if hidden(r) {
			b.WriteString(escapeRune(r, `\U%08x`))
			continue
		}
		b.WriteRune(r)
	}
	return []byte(b.String())
}

// Hides reports whether s has a character outside ASCII that a terminal does
// not show as itself.
func Hides(s string) bool {
	return strings.ContainsFunc(s, hidden)
}

func hidden(r rune) bool {
	return r == 0x7f || r > 0x7f && !shown(r)
}

// escapeRune writes r as \uXXXX. A character above U+FFFF uses the format
// wide, or a pair of surrogates, as in JSON, when wide is empty.
func escapeRune(r rune, wide string) string {
	if r <= 0xffff {
		return fmt.Sprintf(`\u%04x`, r)
	}
	if wide != "" {
		return fmt.Sprintf(wide, r)
	}
	r -= 0x10000
	return fmt.Sprintf(`\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
}

// blankRunes are letters and symbols that a terminal draws as nothing or as a
// space.
var blankRunes = map[rune]bool{0x034f: true, 0x115f: true, 0x1160: true, 0x17b4: true, 0x17b5: true, 0x2800: true, 0x3164: true, 0xffa0: true}

func shown(r rune) bool {
	return unicode.IsPrint(r) && !blankRunes[r] && !unicode.Is(unicode.Variation_Selector, r)
}
