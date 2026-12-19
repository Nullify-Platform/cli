package termsafe

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriter(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		want   string
	}{
		{name: "plain lines", writes: []string{"a\nb\n"}, want: "a\nb\n"},
		{name: "prompt without newline flushes immediately", writes: []string{"prompt> "}, want: "prompt> "},
		{name: "osc split across writes", writes: []string{"x\x1b]0;ti", "tle\x07y\n"}, want: "xy\n"},
		{name: "osc st split across writes", writes: []string{"x\x1b]0;title\x1b", "\\y"}, want: "xy"},
		{name: "sgr split across writes kept", writes: []string{"a\x1b[1;", "31mred\x1b[0m"}, want: "a\x1b[1;31mred\x1b[0m"},
		{name: "bidi utf8 split across writes", writes: []string{"a\xe2\x80", "\xae" + "b"}, want: "ab"},
		{name: "partial last line is flushed", writes: []string{"a\n", "b\x1b[2J"}, want: "a\nb"},
		{name: "unterminated osc flushed cleanly", writes: []string{"ok\x1b]0;never ends"}, want: "ok"},
		{name: "long line without newline", writes: []string{strings.Repeat("z", maxPending)}, want: strings.Repeat("z", maxPending)},
		{name: "oversized unterminated osc dropped", writes: []string{"ok\x1b]0;" + strings.Repeat("a", maxPending)}, want: "ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := NewWriter(&buf)
			for _, s := range tt.writes {
				n, err := w.Write([]byte(s))
				require.NoError(t, err)
				require.Equal(t, len(s), n)
			}
			require.NoError(t, w.Flush())
			require.Equal(t, tt.want, buf.String())
		})
	}
}
