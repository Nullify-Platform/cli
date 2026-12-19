package termsafe

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestSanitize(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		sanitized string
		plain     string
	}{
		{name: "plain text", in: "hello world", sanitized: "hello world", plain: "hello world"},
		{name: "newline and tab", in: "a\tb\nc", sanitized: "a\tb\nc", plain: "a\tb\nc"},
		{name: "sgr kept", in: "\x1b[1;31mred\x1b[0m", sanitized: "\x1b[1;31mred\x1b[0m", plain: "red"},
		{name: "sgr with colon", in: "\x1b[38:2:1:2:3mx\x1b[m", sanitized: "\x1b[38:2:1:2:3mx\x1b[m", plain: "x"},
		{name: "cursor move removed", in: "a\x1b[2Jb\x1b[10;5Hc", sanitized: "abc", plain: "abc"},
		{name: "private csi removed", in: "\x1b[?1049hx\x1b[?25l", sanitized: "x", plain: "x"},
		{name: "osc title with bel", in: "\x1b]0;evil\x07ok", sanitized: "ok", plain: "ok"},
		{name: "osc 52 clipboard with st", in: "\x1b]52;c;ZXZpbA==\x1b\\ok", sanitized: "ok", plain: "ok"},
		{name: "osc hyperlink", in: "\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\", sanitized: "link", plain: "link"},
		{name: "dcs removed", in: "\x1bPq#0;2;0;0;0\x1b\\after", sanitized: "after", plain: "after"},
		{name: "apc removed", in: "\x1b_Gf=24;AAAA\x1b\\x", sanitized: "x", plain: "x"},
		{name: "pm removed", in: "\x1b^secret\x1b\\ok", sanitized: "ok", plain: "ok"},
		{name: "sos removed", in: "\x1bXpayload\x1b\\ok", sanitized: "ok", plain: "ok"},
		{name: "unterminated osc", in: "ok\x1b]0;never ends", sanitized: "ok", plain: "ok"},
		{name: "two byte escape", in: "a\x1bcb\x1b7c\x1b(Bd", sanitized: "abcd", plain: "abcd"},
		{name: "c0 controls removed", in: "a\rb\x08c\x00d\x7fe\x07", sanitized: "abcde", plain: "abcde"},
		{name: "c1 csi removed", in: "a\u009b2Jb", sanitized: "ab", plain: "ab"},
		{name: "c1 osc removed", in: "a\u009d0;t\u009cb", sanitized: "ab", plain: "ab"},
		{name: "c1 control removed", in: "a\u0085b", sanitized: "ab", plain: "ab"},
		{name: "bidi override removed", in: "abc\u202edcba\u202c\u2066x\u2069", sanitized: "abcdcbax", plain: "abcdcbax"},
		{name: "invalid utf8 replaced", in: "a\xffb", sanitized: "a\ufffdb", plain: "a\ufffdb"},
		{name: "raw c1 byte replaced", in: "a\x9b2Jb", sanitized: "a\ufffd2Jb", plain: "a\ufffd2Jb"},
		{name: "csi cut by control", in: "\x1b[31\x07mx", sanitized: "mx", plain: "mx"},
		{name: "lone escape at end", in: "x\x1b", sanitized: "x", plain: "x"},
		{name: "unicode kept", in: "✓ héllo ❯ 日本", sanitized: "✓ héllo ❯ 日本", plain: "✓ héllo ❯ 日本"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.sanitized, Sanitize(tt.in))
			require.Equal(t, tt.plain, Plain(tt.in))
		})
	}
}

func TestLine(t *testing.T) {
	require.Equal(t, "a b c", Line("a\nb\tc\x1b[1m"))
}

func FuzzSanitize(f *testing.F) {
	for _, seed := range []string{
		"plain", "\x1b[31mred\x1b[0m", "\x1b]0;t\x07", "\x1bP1$r\x1b\\", "\u009b31m", "\u202e", "\xff\xfe",
		"\x1b[?2004h", "\x1b\x1b[1m", "a\x1b[", "\x1b]8;;u\x1b\\x\x1b]8;;\x1b\\",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, in string) {
		for _, out := range []string{Sanitize(in), Plain(in)} {
			require.True(t, utf8.ValidString(out))
			require.Equal(t, out, Sanitize(out))
			requireSafe(t, out)
		}
		require.NotContains(t, Plain(in), "\x1b")
	})
}

func requireSafe(t *testing.T, s string) {
	t.Helper()

	for i := 0; i < len(s); i++ {
		if s[i] != esc {
			continue
		}
		end := csiEnd(s, i+2)
		require.True(t, strings.HasPrefix(s[i:], "\x1b[") && sgr(s[i+2:end]), "escape outside SGR in %q", s)
		i = end - 1
	}
	for _, r := range s {
		require.False(t, r < 0x20 && r != '\n' && r != '\t' && r != esc, "control %U in %q", r, s)
		require.False(t, r == del || (r >= 0x80 && r <= 0x9f) || bidi(r), "unsafe %U in %q", r, s)
	}
}
