package termsafe

import (
	"bytes"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ScreenEnter opens the alternate screen for the output of a Screen.
	ScreenEnter = "\x1b[?1049h\x1b[2J\x1b[H"
	// ScreenClear clears the screen and the state that earlier output left.
	ScreenClear = screenReset + "\x1b[2J\x1b[H"
	// ScreenLeave undoes every mode that a Screen lets through and returns to
	// the screen that ScreenEnter left.
	ScreenLeave = screenReset + "\x1b[?1049l"

	screenReset = "\x1b[0m\x1b[r\x1b[4l\x1b[?1l\x1b[?6l\x1b[?7h\x1b[?12l\x1b[?25h" +
		"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1006l\x1b[?2004l\x1b[?2026l\x1b>\x1b(B\x1b)B\x0f\x1b[0 q"

	maxSequence = 128
	// maxParameter bounds one CSI parameter: a larger one makes some
	// terminals do unbounded work.
	maxParameter = 9999
)

// screenModes are the DEC private modes that a full screen program needs and
// that ScreenLeave resets. The alternate screen is not one of them: the local
// side owns it.
var screenModes = []string{"1", "6", "7", "12", "25", "1000", "1002", "1003", "1004", "1006", "2004", "2026"}

// cursorFinals are the final bytes of the CSI sequences that only draw or
// move the cursor.
const cursorFinals = "@ABCDEFGHIKLMPSTXZ`abdefrsu"

type screenState int

const (
	screenGround screenState = iota
	screenEscape
	screenCSI
	screenString
	screenStringEscape
)

// Screen writes the output of a remote terminal program to a local terminal.
// It lets through text, colours, cursor movement, drawing and the modes in
// screenModes. It removes everything else: the sequences that change the
// clipboard, the title, a link or the window, that print, that show a
// notification, that switch the keyboard protocol or the alternate screen, and
// every question that makes the local terminal type an answer. A sequence can
// arrive in parts.
type Screen struct {
	w     io.Writer
	state screenState
	seq   []byte
	rune  []byte
	// home says that the cursor is in the first cell and nothing was drawn since.
	home   bool
	erased bool
}

// NewScreen returns a Screen that writes to w.
func NewScreen(w io.Writer) *Screen {
	return &Screen{w: w}
}

// Reset forgets an unfinished sequence, for output that starts again.
func (s *Screen) Reset() {
	s.state, s.seq, s.rune = screenGround, nil, nil
}

// Erased reports whether the output erased the whole screen since the last
// call.
func (s *Screen) Erased() bool {
	erased := s.erased
	s.erased = false
	return erased
}

// Write filters p and writes what is left in one call.
func (s *Screen) Write(p []byte) (int, error) {
	var out bytes.Buffer
	for _, c := range p {
		s.step(c, &out)
	}
	if out.Len() > 0 {
		if _, err := s.w.Write(out.Bytes()); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (s *Screen) step(c byte, out *bytes.Buffer) {
	if c == 0x18 || c == 0x1a {
		s.Reset()
		return
	}
	if len(s.rune) > 0 || c >= 0x80 {
		s.stepRune(c, out)
		return
	}

	switch s.state {
	case screenGround:
		s.ground(c, out)
	case screenEscape:
		s.escape(c, out)
	case screenCSI:
		s.csi(c, out)
	case screenString:
		switch c {
		case bel:
			s.state = screenGround
		case esc:
			s.state = screenStringEscape
		}
	case screenStringEscape:
		if c == '\\' {
			s.state = screenGround
			return
		}
		s.begin()
		s.escape(c, out)
	}
}

func (s *Screen) ground(c byte, out *bytes.Buffer) {
	switch {
	case c == esc:
		s.begin()
	case c >= 0x20 && c != del, c >= bel && c <= 0x0f:
		s.home = false
		out.WriteByte(c)
	}
}

func (s *Screen) begin() {
	s.state, s.seq = screenEscape, []byte{esc}
}

// stepRune collects a UTF-8 character. An invalid byte becomes U+FFFD, and
// the byte that ended an unfinished character is read again.
func (s *Screen) stepRune(c byte, out *bytes.Buffer) {
	s.rune = append(s.rune, c)
	if !utf8.FullRune(s.rune) {
		return
	}
	r, size := utf8.DecodeRune(s.rune)
	rest := s.rune[size:]
	s.rune = nil
	s.putRune(r, out)
	for _, again := range rest {
		s.step(again, out)
	}
}

func (s *Screen) putRune(r rune, out *bytes.Buffer) {
	switch s.state {
	case screenString:
		if r == 0x9c {
			s.state = screenGround
		}
		return
	case screenStringEscape:
		s.state = screenString
		return
	}
	s.state, s.home = screenGround, false

	switch {
	case r == 0x9b:
		s.state, s.seq = screenCSI, nil
	case r == 0x90, r == 0x98, r >= 0x9d && r <= 0x9f:
		s.state = screenString
	case r >= 0x80 && r <= 0x9f, bidi(r), invisible(r):
	default:
		out.WriteRune(r)
	}
}

func (s *Screen) escape(c byte, out *bytes.Buffer) {
	s.seq = append(s.seq, c)
	if len(s.seq) > 2 {
		s.charset(c, out)
		return
	}

	switch {
	case c == esc:
		s.begin()
	case c == '[':
		s.state = screenCSI
	case strings.IndexByte("]PX^_", c) >= 0:
		s.state = screenString
	case c >= 0x20 && c <= 0x2f:
	case strings.IndexByte("78DEM=>", c) >= 0:
		out.Write(s.seq)
		s.state, s.home = screenGround, false
	default:
		s.state = screenGround
		s.control(c, out)
	}
}

// charset ends an escape with an intermediate byte. Only the ASCII and line
// drawing character sets pass.
func (s *Screen) charset(c byte, out *bytes.Buffer) {
	if c >= 0x20 && c <= 0x2f && len(s.seq) < maxSequence {
		return
	}
	s.state = screenGround
	if len(s.seq) == 3 && strings.IndexByte("()", s.seq[1]) >= 0 && strings.IndexByte("0B", c) >= 0 {
		out.Write(s.seq)
		return
	}
	s.control(c, out)
}

// control reads a control character that cut a sequence short.
func (s *Screen) control(c byte, out *bytes.Buffer) {
	if c < 0x20 {
		s.ground(c, out)
	}
}

func (s *Screen) csi(c byte, out *bytes.Buffer) {
	switch {
	case c < 0x20 || c == del:
		s.state = screenGround
		s.control(c, out)
	case c < 0x40:
		if len(s.seq) < maxSequence {
			s.seq = append(s.seq, c)
		}
	default:
		s.state = screenGround
		body := strings.TrimPrefix(string(s.seq), "\x1b[")
		if len(s.seq) < maxSequence {
			out.WriteString(screenCSISequence(body, c))
			s.track(body, c)
		}
	}
}

// track notes a sequence that erases the whole screen: it erases everything,
// or it erases what follows the first cell.
func (s *Screen) track(body string, final byte) {
	switch final {
	case 'J':
		s.erased = s.erased || body == "2" || s.home && (body == "" || body == "0")
	case 'm':
	default:
		s.home = final == 'H' && (body == "" || body == "1;1")
	}
}

// screenCSISequence returns the CSI sequence with the parameters body and the
// final byte to write, or "" when it does not pass.
func screenCSISequence(body string, final byte) string {
	if modes, ok := strings.CutPrefix(body, "?"); ok {
		return privateModes(modes, final)
	}
	if style, ok := strings.CutSuffix(body, " "); ok {
		if final == 'q' && parameters(style, "") {
			return "\x1b[" + body + "q"
		}
		return ""
	}

	switch {
	case final == 'm' && parameters(body, ";:"):
	case final == 'J' && slices.Contains([]string{"", "0", "1", "2"}, body):
	case (final == 'h' || final == 'l') && body == "4":
	case strings.IndexByte(cursorFinals, final) >= 0 && parameters(body, ";"):
	default:
		return ""
	}
	return "\x1b[" + body + string(final)
}

func privateModes(body string, final byte) string {
	if final != 'h' && final != 'l' {
		return ""
	}
	kept := slices.DeleteFunc(strings.Split(body, ";"), func(mode string) bool { return !slices.Contains(screenModes, mode) })
	if len(kept) == 0 {
		return ""
	}
	return "\x1b[?" + strings.Join(kept, ";") + string(final)
}

// parameters reports whether body holds only numbers up to maxParameter
// between the separators.
func parameters(body, separators string) bool {
	for _, field := range strings.FieldsFunc(body, func(r rune) bool { return strings.ContainsRune(separators, r) }) {
		if n, err := strconv.ParseUint(field, 10, 32); err != nil || n > maxParameter {
			return false
		}
	}
	return true
}

// invisible reports a character that takes no space and only hides text. The
// joiners stay, because emoji and some scripts need them.
func invisible(r rune) bool {
	return unicode.Is(unicode.Cf, r) && r != 0x200c && r != 0x200d || r == 0x034f || r >= 0xe0100 && r <= 0xe01ef
}
