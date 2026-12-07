package transcript

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTruncateCells(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
		want  string
	}{
		{name: "an emoji that a grapheme terminal draws two cells wide is cut", text: strings.Repeat("☺️", 3), width: 4,
			want: "☺️…"},
		{name: "no room gives no text", text: "abc", width: 0, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, TruncateCells(tt.text, tt.width))
		})
	}
}
