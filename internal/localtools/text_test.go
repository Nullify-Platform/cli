package localtools

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDisplaySafe(t *testing.T) {
	tests := []struct {
		name         string
		in           string
		keepNewlines bool
		want         string
	}{
		{name: "plain", in: "go test ./...", want: "go test ./..."},
		{name: "escape sequence", in: "ls \x1b]8;;http://x\x07", want: `ls \x1b]8;;http://x\x07`},
		{name: "carriage return", in: "safe\rrm -rf x", want: `safe\x0drm -rf x`},
		{name: "bidi override", in: "a\u202eb\u2066c", want: `a\u202eb\u2066c`},
		{name: "zero width", in: "r\u200bm", want: `r\u200bm`},
		{name: "byte order mark", in: "\ufeffx", want: `\ufeffx`},
		{name: "c1 control", in: "a\u0085b", want: `a\x85b`},
		{name: "invalid utf-8", in: "a\xffb", want: "a\ufffdb"},
		{name: "newline escaped", in: "a\nb", want: `a\nb`},
		{name: "newline kept", in: "a\nb\tc", keepNewlines: true, want: "a\nb\tc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, displaySafe(tt.in, tt.keepNewlines))
		})
	}
}

func TestCleanOutput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "colour codes", in: "\x1b[1;32mok\x1b[0m", want: "ok"},
		{name: "progress bar keeps the last segment", in: "10%\r50%\r100%\ndone", want: "100%\ndone"},
		{name: "crlf", in: "a\r\nb\r\n", want: "a\nb\n"},
		{name: "control character", in: "a\x07b", want: `a\u0007b`},
		{name: "invalid utf-8", in: "a\xc3", want: "a\ufffd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, cleanOutput(tt.in))
		})
	}
}

func TestCaptureKeepsRunesWhole(t *testing.T) {
	c := &capture{}
	body := strings.Repeat("é", 20_000)

	_, err := c.Write([]byte(body))
	require.NoError(t, err)
	out, total := c.output()

	require.Equal(t, int64(40_000), total)
	require.Equal(t, strings.Repeat("é", shellHeadBytes/2)+"\n[… 13376 bytes omitted …]\n"+strings.Repeat("é", shellTailBytes/2), out)
}

func TestCutBytes(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{in: "abc", n: 5, want: "abc"},
		{in: "aé", n: 2, want: "a"},
		{in: "aé", n: 3, want: "aé"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, cutBytes(tt.in, tt.n))
		})
	}
}

func TestBuildDiffCountsTheLinesItCuts(t *testing.T) {
	tests := []struct {
		name        string
		before      string
		after       string
		wantShown   int
		wantOmitted int
	}{
		{name: "a diff within the limit", before: "a\n", after: "b\n", wantShown: 2},
		{name: "a diff over the limit", before: strings.Repeat("a\n", 1500), after: strings.Repeat("b\n", 1500),
			wantShown: diffMaxLines, wantOmitted: 3000 - diffMaxLines},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := buildDiff("f.txt", tt.before, tt.after)

			shown := 0
			for _, h := range d.Hunks {
				shown += len(h.Lines)
			}
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantShown, shown)
			require.Equal(t, tt.wantOmitted, d.Omitted)
		})
	}
}
