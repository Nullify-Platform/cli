package tui

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWrapLines(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
		want  string
	}{
		{name: "a notice wraps between words", width: 40,
			text: "The usage ledger does not record which chat a run belongs to, so this is not the cost of this chat alone.",
			want: "The usage ledger does not record which\nchat a run belongs to, so this is not\nthe cost of this chat alone."},
		{name: "an indented report line keeps its indent", width: 40,
			text: "      Both come from req.query.q in the new unauthenticated GET /orders/search route.",
			want: "      Both come from req.query.q in the\n      new unauthenticated GET\n      /orders/search route."},
		{name: "a short table is unchanged", width: 40,
			text: "  Messages               3 (1.2 KB)\n  Local tool calls       5",
			want: "  Messages               3 (1.2 KB)\n  Local tool calls       5"},
		{name: "an unknown width is unchanged", width: 0,
			text: "unsanitised into a SQL string",
			want: "unsanitised into a SQL string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, wrapLines(tt.text, tt.width))
		})
	}
}
