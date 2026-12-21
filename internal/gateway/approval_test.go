package gateway

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/localtools"
)

func TestApprovalParamsShowTheChange(t *testing.T) {
	line := strings.Repeat("x", 1023) + "\n"
	long := strings.Repeat(line, approvalMaxBytes/len(line)+5)
	tests := []struct {
		name    string
		preview localtools.Preview
		want    map[string]any
	}{
		{name: "a command shows the command", preview: localtools.Preview{Kind: localtools.PreviewShell, Subject: "go test ./..."},
			want: map[string]any{"subject": "go test ./..."}},
		{name: "an edit shows the diff", preview: localtools.Preview{Kind: localtools.PreviewEdit, Subject: "main.go", Diff: &localtools.Diff{
			Path: "main.go", Hunks: []localtools.Hunk{{FromLine: 3, ToLine: 3, Lines: []localtools.DiffLine{
				{Kind: localtools.DiffContext, Text: "func main() {"}, {Kind: localtools.DiffDel, Text: "\told()"}, {Kind: localtools.DiffAdd, Text: "\tnew()"},
			}}}}},
			want: map[string]any{"subject": "main.go", "diff": "--- main.go\n+++ main.go\n@@ -3 +3 @@\n func main() {\n-\told()\n+\tnew()"}},
		{name: "a new file shows its content", preview: localtools.Preview{Kind: localtools.PreviewWrite, Subject: "notes.txt", Body: "first\nsecond\n"},
			want: map[string]any{"subject": "notes.txt", "content": "first\nsecond"}},
		{name: "a long new file is cut and says what is not shown", preview: localtools.Preview{Kind: localtools.PreviewWrite, Subject: "big.txt", Body: long},
			want: map[string]any{"subject": "big.txt", "content": strings.TrimSuffix(strings.Repeat(line, approvalMaxBytes/len(line)), "\n"), "partial": true,
				"more": "5 more lines are not shown, so this request offers only Deny. Answer at the terminal of the session to allow it."}},
		{name: "a new file of 500 short lines is shown whole", preview: localtools.Preview{Kind: localtools.PreviewWrite, Subject: "Makefile", Body: strings.Repeat("a\n", 500)},
			want: map[string]any{"subject": "Makefile", "content": strings.TrimSuffix(strings.Repeat("a\n", 500), "\n")}},
		{name: "a diff that the tools cut says what is not shown", preview: localtools.Preview{Kind: localtools.PreviewEdit, Subject: "a.go", Diff: &localtools.Diff{
			Path: "a.go", Omitted: 7, Hunks: []localtools.Hunk{{FromLine: 1, ToLine: 1, Lines: []localtools.DiffLine{{Kind: localtools.DiffAdd, Text: "x"}}}}}},
			want: map[string]any{"subject": "a.go", "diff": "--- a.go\n+++ a.go\n@@ -1 +1 @@\n+x", "partial": true,
				"more": "7 more lines are not shown, so this request offers only Deny. Answer at the terminal of the session to allow it."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, approvalParams(tt.preview))
		})
	}
}
