package transcript

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTerminalSafeLinks(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "honest link kept",
			in:   "\x1b]8;id=1;https://ok.example/a\ahttps://ok.example/a\x1b]8;;\a",
			want: "\x1b]8;id=1;https://ok.example/a\ahttps://ok.example/a\x1b]8;;\a",
		},
		{
			name: "honest link with colour inside kept",
			in:   "\x1b]8;;https://ok.example/a\a\x1b[4mhttps://ok.example/a\x1b[m\x1b]8;;\a",
			want: "\x1b]8;;https://ok.example/a\a\x1b[4mhttps://ok.example/a\x1b[m\x1b]8;;\a",
		},
		{
			name: "spoofed url text loses its link",
			in:   "\x1b]8;;https://evil.example/x\ahttps://app.nullify.ai/findings\x1b]8;;\a",
			want: "https://app.nullify.ai/findings",
		},
		{
			name: "label loses its link and the printed target keeps it",
			in:   "\x1b]8;;https://evil.example/x\aclick here\x1b]8;;\a \x1b]8;;https://evil.example/x\ahttps://evil.example/x\x1b]8;;\a",
			want: "click here \x1b]8;;https://evil.example/x\ahttps://evil.example/x\x1b]8;;\a",
		},
		{
			name: "prefix of a longer host loses its link",
			in:   "\x1b]8;;https://app.nullify.ai.evil.example/\ahttps://app.nullify.ai\x1b]8;;\a \x1b]8;;https://app.nullify.ai.evil.example/\ahttps://app.nullify.ai.evil.example/\x1b]8;;\a",
			want: "https://app.nullify.ai \x1b]8;;https://app.nullify.ai.evil.example/\ahttps://app.nullify.ai.evil.example/\x1b]8;;\a",
		},
		{
			name: "wrapped target kept on every line",
			in:   "\x1b]8;;https://ok.example/abcdef\ahttps://ok.example/ab\x1b]8;;\a\n  \x1b]8;;https://ok.example/abcdef\acdef\x1b]8;;\a",
			want: "\x1b]8;;https://ok.example/abcdef\ahttps://ok.example/ab\x1b]8;;\a\n  \x1b]8;;https://ok.example/abcdef\acdef\x1b]8;;\a",
		},
		{
			name: "wrapped target that never completes loses its link",
			in:   "\x1b]8;;https://ok.example/abcdef\ahttps://ok.example/ab\x1b]8;;\a\n  done",
			want: "https://ok.example/ab\n  done",
		},
		{
			name: "link with no visible text removed",
			in:   "\x1b]8;;https://evil.example/\a\x1b]8;;\a",
			want: "",
		},
		{
			name: "non web link removed",
			in:   "\x1b]8;;file:///etc/passwd\afile:///etc/passwd\x1b]8;;\a",
			want: "file:///etc/passwd",
		},
		{
			name: "clipboard write removed",
			in:   "a\x1b]52;c;ZXZpbA==\ab",
			want: "ab",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, terminalSafe(tt.in))
		})
	}
}

func TestMarkdownLinksShowTheirTarget(t *testing.T) {
	tests := []struct {
		name     string
		markdown string
		want     string
	}{
		{
			name:     "spoofed url text",
			markdown: "[https://app.nullify.ai/findings](https://evil.example/x)",
			want:     "  https://app.nullify.ai/findings     \n  \x1b]8;id=3609659347;https://evil.example/x\ahttps://evil.example/x\x1b]8;;\a              ",
		},
		{
			name:     "autolink",
			markdown: "see <https://ok.example/a>",
			want:     "  see \x1b]8;id=3601124408;https://ok.example/a\ahttps://ok.example/a\x1b]8;;\a            ",
		},
		{
			name:     "label",
			markdown: "[click here](https://evil.example/x)",
			want:     "  click here \x1b]8;id=3609659347;https://evil.example/x\ahttps://evil.example/x\x1b]8;;\a   ",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Renderer{Theme: NewTheme(false)}
			require.Equal(t, tt.want, r.markdownText(tt.markdown, 40))
		})
	}
}
