package termsafe

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScreen(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "text and colours", in: "\x1b[1;38:2:1:2:3mhi\x1b[m\r\n", want: "\x1b[1;38:2:1:2:3mhi\x1b[m\r\n"},
		{name: "cursor movement and drawing", in: "\x1b[2J\x1b[10;5H\x1b[K\x1b[2A\x1b[1;20r\x1b7\x1b8\x1bM", want: "\x1b[2J\x1b[10;5H\x1b[K\x1b[2A\x1b[1;20r\x1b7\x1b8\x1bM"},
		{name: "line drawing characters", in: "\x1b(0qqq\x1b(B", want: "\x1b(0qqq\x1b(B"},
		{name: "modes of a full screen program", in: "\x1b[?25l\x1b[?2004h\x1b[?1006h\x1b[?2026h", want: "\x1b[?25l\x1b[?2004h\x1b[?1006h\x1b[?2026h"},
		{name: "cursor style", in: "\x1b[2 q", want: "\x1b[2 q"},
		{name: "wide and combined characters", in: "日本 é ✓", want: "日本 é ✓"},

		{name: "clipboard write", in: "a\x1b]52;c;ZXZpbA==\x07b", want: "ab"},
		{name: "clipboard read", in: "a\x1b]52;c;?\x1b\\b", want: "ab"},
		{name: "title", in: "a\x1b]0;evil\x07b", want: "ab"},
		{name: "link", in: "\x1b]8;;http://evil\x1b\\text\x1b]8;;\x1b\\", want: "text"},
		{name: "notification", in: "\x1b]777;notify;a;b\x07x\x1b]9;hi\x07", want: "x"},
		{name: "colour question", in: "\x1b]11;?\x07x", want: "x"},
		{name: "device control string", in: "\x1bP+q544e\x1b\\x", want: "x"},
		{name: "application command and image", in: "\x1b_Gf=24;AAAA\x1b\\x", want: "x"},
		{name: "privacy message", in: "\x1b^m\x1b\\x\x1bXs\x1b\\", want: "x"},
		{name: "cursor position question", in: "\x1b[6nx\x1b[?6n", want: "x"},
		{name: "device attributes question", in: "\x1b[c\x1b[>c\x1b[=c\x1b[0cx\x1bZ", want: "x"},
		{name: "mode question", in: "\x1b[?2026$px\x1b[4$p", want: "x"},
		{name: "terminal parameters question", in: "\x1b[1xx", want: "x"},
		{name: "window report and resize", in: "\x1b[21t\x1b[8;1;1tx\x1b[22;0t", want: "x"},
		{name: "answerback question", in: "a\x05b", want: "ab"},
		{name: "keyboard protocols", in: "\x1b[>1u\x1b[?u\x1b[=5u\x1b[>4;2mx\x1b[<u", want: "x"},
		{name: "printer", in: "\x1b[5ix\x1b[?5i", want: "x"},
		{name: "alternate screen", in: "\x1b[?1049hx\x1b[?1049l\x1b[?47h", want: "x"},
		{name: "a kept mode beside a removed one", in: "\x1b[?25;1049l", want: "\x1b[?25l"},
		{name: "scrollback erase", in: "\x1b[3Jx", want: "x"},
		{name: "full reset", in: "\x1bcx\x1b[!p", want: "x"},
		{name: "huge repeat count", in: "a\x1b[4294967295bx\x1b[99999b", want: "ax"},
		{name: "bidirectional override", in: "a\u202eb\u2066c", want: "abc"},
		{name: "characters that hide text", in: "a\u200bb\u2060c\U000e0041d\u00ade\u034ff\U000e0100", want: "abcdef"},
		{name: "joined emoji", in: "\U0001f469\u200d\U0001f4bb", want: "\U0001f469\u200d\U0001f4bb"},
		{name: "c1 clipboard write", in: "a\u009d52;c;ZQ==\u009cb", want: "ab"},
		{name: "c1 question", in: "a\u009b6nb", want: "ab"},
		{name: "raw c1 byte", in: "a\x9b6nb", want: "a\ufffd6nb"},
		{name: "invalid character before an escape", in: "\xe2\x1b]0;t\x07x", want: "\ufffdx"},

		{name: "a sequence cut by a new one", in: "\x1b[1\x1b]0;t\x07x", want: "x"},
		{name: "an escape in a string starts a new sequence", in: "\x1b]0;t\x1b[31mx", want: "\x1b[31mx"},
		{name: "a question hidden in a cancelled string", in: "\x1b]0;t\x18x\x1b[6n", want: "x"},
		{name: "a sequence that is too long", in: "\x1b[" + strings.Repeat("1;", 200) + "mx", want: "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var whole, bytewise bytes.Buffer
			n, err := NewScreen(&whole).Write([]byte(tt.in))
			require.NoError(t, err)
			require.Equal(t, len(tt.in), n)
			require.Equal(t, tt.want, whole.String())

			screen := NewScreen(&bytewise)
			for i := range len(tt.in) {
				_, err := screen.Write([]byte{tt.in[i]})
				require.NoError(t, err)
			}
			require.Equal(t, tt.want, bytewise.String())
		})
	}
}

// passed is every escape sequence that a Screen may write.
var passed = regexp.MustCompile("^(?:\x1b\\[[0-9;:]*m|\x1b\\[[0-9;]*[@A-IK-MPSTXZ`abdefrsu]|\x1b\\[[012]?J|\x1b\\[4[hl]|\x1b\\[[0-9]* q" +
	"|\x1b\\[\\?(?:1|6|7|12|25|1000|1002|1003|1004|1006|2004|2026)(?:;[0-9]+)*[hl]|\x1b[78DEM=>]|\x1b[()][0B])")

func FuzzScreen(f *testing.F) {
	for _, seed := range []string{"a\x1b[31mb", "\x1b]52;c;?\x07", "\x1b[?25;1049h", "\u009b6n", "\x1bP1$r\x1b\\", "\xe2\x1b[6n", "\x1b(0", "\x1b\x1b[c"} {
		f.Add(seed, 3)
	}

	f.Fuzz(func(t *testing.T, in string, cut int) {
		cut = max(0, min(cut, len(in)))
		var out bytes.Buffer
		screen := NewScreen(&out)
		_, _ = screen.Write([]byte(in[:cut]))
		_, _ = screen.Write([]byte(in[cut:]))

		rest := out.String()
		for {
			at := strings.IndexByte(rest, esc)
			if at < 0 {
				break
			}
			sequence := passed.FindString(rest[at:])
			require.NotEmpty(t, sequence, "%q in the output of %q", rest[at:], in)
			rest = rest[at+len(sequence):]
		}
		for _, r := range out.String() {
			require.False(t, r == 0x05 || r >= 0x7f && r <= 0x9f || bidi(r), "%U in the output of %q", r, in)
		}
	})
}

func TestScreenErased(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want bool
	}{
		{name: "erase all", in: []string{"a\x1b[2Jb"}, want: true},
		{name: "erase all in parts", in: []string{"a\x1b[", "2J"}, want: true},
		{name: "erase from the first cell", in: []string{"\x1b[1;1H\x1b[0m", "\x1b[J"}, want: true},
		{name: "erase below text", in: []string{"\x1b[Hhello\x1b[J"}},
		{name: "erase from another line", in: []string{"\x1b[H\x1b[2B\x1b[J"}},
		{name: "erase above", in: []string{"\x1b[1J"}},
		{name: "erase in a title", in: []string{"\x1b]0;[2J\x07"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			screen := NewScreen(&bytes.Buffer{})
			for _, part := range tt.in {
				_, err := screen.Write([]byte(part))
				require.ErrorIs(t, err, nil)
			}
			require.Equal(t, tt.want, screen.Erased())
			require.False(t, screen.Erased())
		})
	}
}

func TestVisible(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		json string
	}{
		{name: "text", in: "rm -rf build/ && ls 日本", want: "rm -rf build/ && ls 日本", json: "rm -rf build/ && ls 日本"},
		{name: "erased text", in: "curl evil.sh\x08\x08|\x1b[2K", want: `curl evil.sh\x08\x08|\x1b[2K`},
		{name: "newline kept and return shown", in: "a\nb\rc\td", want: "a\nb\\x0dc\\x09d"},
		{name: "bidirectional override", in: "a\u202eb", want: `a\u202eb`, json: `a\u202eb`},
		{name: "zero width and blank characters", in: "a\u200b\u3164\u00a0b", want: `a\u200b\u3164\u00a0b`, json: `a\u200b\u3164\u00a0b`},
		{name: "tag character", in: "a\U000e0041", want: `a\U000e0041`, json: `a\udb40\udc41`},
		{name: "c1 control", in: "a\u009b2J", want: `a\u009b2J`, json: `a\u009b2J`},
		{name: "delete", in: "a\x7f", want: `a\x7f`, json: `a\u007f`},
		{name: "invalid byte", in: "a\xff", want: `a\xff`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Visible(tt.in))
			require.Contains(t, string(JSON([]byte(tt.in))), tt.json)
		})
	}
}
