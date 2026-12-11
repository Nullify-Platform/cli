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
// tabs, SGR colour sequences and honest OSC 8 links to http and https targets. It removes every other escape
// sequence and control character. A link is honest when its visible text is its target, also when the renderer
// wrapped that text over several lines. A link with other visible text keeps the text and loses the link, so the
// text cannot claim one address and open another.
func terminalSafe(s string) string {
	parts := splitTerminal(strings.ToValidUTF8(s, "\uFFFD"))
	keep := honestLinks(parts)

	var b strings.Builder
	for i, p := range parts {
		switch p.kind {
		case partText, partColour:
			b.WriteString(p.text)
		case partLinkOpen, partLinkClose:
			if keep[i] {
				b.WriteString(p.text)
			}
		}
	}
	return b.String()
}

type partKind int

const (
	partText partKind = iota
	partColour
	partLinkOpen
	partLinkClose
)

// terminalPart is one piece of rendered text: safe text, an SGR sequence, or the start or end of an OSC 8 link.
type terminalPart struct {
	kind   partKind
	text   string
	target string
}

// splitTerminal splits s into terminal parts. It drops every escape sequence that is not an SGR sequence or an OSC
// 8 web link, and every unsafe character.
func splitTerminal(s string) []terminalPart {
	var parts []terminalPart
	var text strings.Builder
	flush := func() {
		if text.Len() > 0 {
			parts = append(parts, terminalPart{kind: partText, text: text.String()})
			text.Reset()
		}
	}

	for i := 0; i < len(s); {
		if s[i] == ansiESC {
			seq := escapeSequence(s[i:])
			i += len(seq)
			if isColour(seq) {
				flush()
				parts = append(parts, terminalPart{kind: partColour, text: seq})
				continue
			}
			target, ok := webLinkTarget(seq)
			if !ok {
				continue
			}
			flush()
			kind := partLinkOpen
			if target == "" {
				kind = partLinkClose
			}
			parts = append(parts, terminalPart{kind: kind, text: seq, target: target})
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if !chat.IsUnsafeRune(r) {
			text.WriteRune(r)
		}
		i += size
	}
	flush()
	return parts
}

// linkSpan is one OSC 8 link: the index of its start, the index of its end (-1 when it has none) and the text it
// shows.
type linkSpan struct {
	open, close int
	target      string
	visible     string
}

// honestLinks returns the indexes of the link sequences to keep. Consecutive links to one target are joined, because
// the renderer starts the link again on each wrapped line. A group is kept only when its joined visible text equals
// the target.
func honestLinks(parts []terminalPart) map[int]bool {
	keep := map[int]bool{}
	var group []linkSpan
	joined := ""
	keepGroup := func() {
		for _, span := range group {
			keep[span.open] = true
			if span.close >= 0 {
				keep[span.close] = true
			}
		}
		group, joined = nil, ""
	}

	for _, span := range linkSpans(parts) {
		if len(group) > 0 && (group[0].target != span.target || !strings.HasPrefix(span.target, joined+span.visible)) {
			group, joined = nil, ""
		}
		if span.visible == "" || !strings.HasPrefix(span.target, joined+span.visible) {
			continue
		}
		group = append(group, span)
		joined += span.visible
		if joined == span.target {
			keepGroup()
		}
	}
	return keep
}

// linkSpans returns the OSC 8 links in parts in order, with the text each one shows without colour sequences.
func linkSpans(parts []terminalPart) []linkSpan {
	var spans []linkSpan
	open := -1
	var visible strings.Builder
	end := func(close int) {
		if open >= 0 {
			spans = append(spans, linkSpan{open: open, close: close, target: parts[open].target, visible: visible.String()})
		}
		open = -1
		visible.Reset()
	}

	for i, p := range parts {
		switch p.kind {
		case partLinkOpen:
			end(-1)
			open = i
		case partLinkClose:
			end(i)
		case partText:
			if open >= 0 {
				visible.WriteString(p.text)
			}
		}
	}
	end(-1)
	return spans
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

// webLinkTarget returns the target of seq when seq is an OSC 8 hyperlink to an http or https target, or an empty
// target when seq is the OSC 8 sequence that ends a link.
func webLinkTarget(seq string) (string, bool) {
	payload, ok := strings.CutPrefix(seq, "\x1b]8;")
	if !ok {
		return "", false
	}
	if p, ok := strings.CutSuffix(payload, "\a"); ok {
		payload = p
	} else if p, ok := strings.CutSuffix(payload, "\x1b\\"); ok {
		payload = p
	} else {
		return "", false
	}
	_, target, ok := strings.Cut(payload, ";")
	if !ok {
		return "", false
	}
	lower := strings.ToLower(target)
	if target == "" || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return target, true
	}
	return "", false
}
