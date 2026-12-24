package daemon

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClaudeVersionNote(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   string
	}{
		{name: "the version of the sandbox image", output: "2.1.280 (Claude Code)\n"},
		{name: "a later version", output: "2.1.358 (Claude Code)\n"},
		{name: "a later minor version", output: "2.2.0 (Claude Code)\n"},
		{name: "an older version", output: "2.1.279 (Claude Code)\n",
			want: "Claude Code 2.1.279 is not supported: messages can fail to reach it. Nullify supports Claude Code 2.1.280 and later. Run 'claude update'."},
		{name: "no version", output: "",
			want: "Nullify could not read the version of Claude Code. Messages can fail to reach it. Nullify supports Claude Code 2.1.280 and later."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, claudeVersionNote(tt.output))
		})
	}
}
