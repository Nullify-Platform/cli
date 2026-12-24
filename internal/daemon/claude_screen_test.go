package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClaudeScreen(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   string
	}{
		{name: "lines", output: "one\r\ntwo", want: "one\ntwo"},
		{name: "a move to the right leaves the characters", output: "a b c\r\x1b[2Cx\x1b[5Gy", want: "a x y"},
		{name: "a move up and an erased line", output: "one\r\ntwo\r\n\x1b[2A\x1b[2Kten", want: "ten\ntwo"},
		{name: "the end of a line is erased", output: "a long line\x1b[1;3H\x1b[K", want: "a"},
		{name: "the rest of the screen is erased", output: "one\r\ntwo\r\nthree\x1b[2;1H\x1b[J", want: "one\n"},
		{name: "the screen is erased", output: "one\x1b[2J\x1b[Htwo", want: "two"},
		{name: "another screen", output: "one\x1b[?1049htwo", want: "two"},
		{name: "colours, titles and questions of the program are not text", output: "\x1b[1;38;5;153mone\x1b[0m\x1b]0;title\x07\x1b[c\x1b(B\x1b7", want: "one"},
		{name: "a place that is too far away", output: "\x1b[99999999;99999999Hx", want: strings.Repeat("\n", maxScreenRows-1) + strings.Repeat(" ", maxScreenCols-1) + "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var whole, parts claudeScreen
			whole.write([]byte(tt.output))
			for _, b := range []byte(tt.output) {
				parts.write([]byte{b})
			}

			require.Equal(t, whole.text(), parts.text())
			require.Equal(t, tt.want, whole.text())
		})
	}
}

// TestClaudeScreenShowsTheQuestionUntilItsAnswer uses the recorded output of
// Claude Code 2.1.358.
func TestClaudeScreenShowsTheQuestionUntilItsAnswer(t *testing.T) {
	question, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-start-question-2.1.358.txt"))
	require.NoError(t, err)
	answered, err := os.ReadFile(filepath.Join("testdata", "claude", "screen-start-answered-2.1.358.txt"))
	require.NoError(t, err)

	var screen claudeScreen
	screen.write(question)
	require.Contains(t, screen.text(), "Make auto mode your default permission mode?")
	require.Contains(t, screen.text(), "enter to confirm · esc to decline")
	screen.write(answered)
	require.NotContains(t, screen.text(), "auto mode")
	require.NotContains(t, screen.text(), "decline")
	require.Contains(t, screen.text(), "manual mode on")
}
