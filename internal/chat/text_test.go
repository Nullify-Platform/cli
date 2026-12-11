package chat

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSafeTextInvisible(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "zero width space", in: "rm\u200b -rf", want: "rm -rf"},
		{name: "zero width joiner and non-joiner", in: "a\u200cb\u200dc", want: "abc"},
		{name: "word joiner and byte order mark", in: "a\u2060b\ufeffc", want: "abc"},
		{name: "soft hyphen", in: "ap\u00adprove", want: "approve"},
		{name: "line and paragraph separators", in: "one\u2028two\u2029three", want: "onetwothree"},
		{name: "tag characters", in: "ok\U000E0041\U000E0042\U000E007F", want: "ok"},
		{name: "invisible operators", in: "a\u2062b", want: "ab"},
		{name: "visible unicode kept", in: "caf\u00e9 \u2713 \u65e5\u672c", want: "caf\u00e9 \u2713 \u65e5\u672c"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, SafeText(tt.in))
			require.Equal(t, tt.want, SafeLine(tt.in))
		})
	}
}
