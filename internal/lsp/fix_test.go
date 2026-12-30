package lsp

import (
	"testing"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/stretchr/testify/require"
)

func hunk(header string, lines ...models.ModelsDiffLine) models.ModelsDiffHunk {
	return models.ModelsDiffHunk{Header: header, WholeRange: models.ModelsDiffRange{Lines: lines}}
}

func diffLine(mode models.ModelsDiffLineMode, number int, content string) models.ModelsDiffLine {
	return models.ModelsDiffLine{Mode: mode, Number: number, Content: content}
}

func TestHunkEdits(t *testing.T) {
	tests := []struct {
		name, text  string
		hunks       []models.ModelsDiffHunk
		moved       []int
		want        []textEdit
		wantChecked bool
		wantErr     error
	}{
		{
			"replace with context", "a\nb\nc\n", []models.ModelsDiffHunk{hunk("@@ -1,3 +1,4 @@", diffLine(2, 1, "a"), diffLine(1, 2, "b"), diffLine(0, 2, "B"), diffLine(0, 3, "B2"), diffLine(2, 3, "c"))}, nil,
			[]textEdit{{Range{Position{1, 0}, Position{2, 0}}, "B\nB2\n"}}, true, nil,
		},
		{
			"two hunks by line numbers", "a\nb\nc\nd\n", []models.ModelsDiffHunk{hunk("", diffLine(1, 1, "a"), diffLine(0, 1, "A"), diffLine(0, 2, "A2")), hunk("", diffLine(0, 5, "new"), diffLine(2, 4, "d"))}, nil,
			[]textEdit{{Range{Position{0, 0}, Position{1, 0}}, "A\nA2\n"}, {Range{Position{3, 0}, Position{3, 0}}, "new\n"}}, true, nil,
		},
		{
			"windows line ends", "a\r\nb\r\n", []models.ModelsDiffHunk{hunk("@@ -2 +2 @@", diffLine(1, 2, "b\r"), diffLine(0, 2, "B"))}, nil,
			[]textEdit{{Range{Position{1, 0}, Position{2, 0}}, "B\r\n"}}, true, nil,
		},
		{
			"last line without a line end", "a\n😀b", []models.ModelsDiffHunk{hunk("@@ -2 +2 @@", diffLine(1, 2, "😀b"), diffLine(0, 2, "B"))}, nil,
			[]textEdit{{Range{Position{1, 0}, Position{1, 3}}, "B"}}, true, nil,
		},
		{
			"remove the last line without a line end", "a\nb", []models.ModelsDiffHunk{hunk("@@ -1,2 +1 @@", diffLine(2, 1, "a"), diffLine(1, 2, "b"))}, nil,
			[]textEdit{{Range{Position{0, 1}, Position{1, 1}}, ""}}, true, nil,
		},
		{
			"add after the last line without a line end", "a\nb", []models.ModelsDiffHunk{hunk("@@ -2 +2,2 @@", diffLine(2, 2, "b"), diffLine(0, 3, "c"))}, nil,
			[]textEdit{{Range{Position{1, 1}, Position{1, 1}}, "\nc"}}, true, nil,
		},
		{
			"new file", "", []models.ModelsDiffHunk{hunk("@@ -0,0 +1,2 @@", diffLine(0, 1, "a"), diffLine(0, 2, "b"))}, nil,
			[]textEdit{{Range{}, "a\nb\n"}}, false, nil,
		},
		{
			"only added lines cannot be checked", "a\nb\n", []models.ModelsDiffHunk{hunk("@@ -1,0 +2 @@", diffLine(0, 2, "x"))}, nil,
			[]textEdit{{Range{Position{1, 0}, Position{1, 0}}, "x\n"}}, false, nil,
		},
		{
			"lines added above", "x\ny\na\nb\n", []models.ModelsDiffHunk{hunk("@@ -2 +2 @@", diffLine(1, 2, "b"), diffLine(0, 2, "B"))}, []int{2, 3, 4},
			[]textEdit{{Range{Position{3, 0}, Position{4, 0}}, "B\n"}}, true, nil,
		},
		{"line gone", "b\na\n", []models.ModelsDiffHunk{hunk("@@ -2 +2 @@", diffLine(1, 2, "b"), diffLine(0, 2, "B"))}, []int{1, -1}, nil, false, errFix},
		{"other text here", "a\nchanged\n", []models.ModelsDiffHunk{hunk("@@ -2 +2 @@", diffLine(1, 2, "b"), diffLine(0, 2, "B"))}, nil, nil, false, errFix},
		{"after the end", "a\n", []models.ModelsDiffHunk{hunk("@@ -9 +9 @@", diffLine(1, 9, "b"))}, nil, nil, false, errFix},
		{"hunks overlap", "a\nb\n", []models.ModelsDiffHunk{hunk("@@ -1,2 +1 @@", diffLine(2, 1, "a"), diffLine(1, 2, "b")), hunk("@@ -2 +1 @@", diffLine(1, 2, "b"))}, nil, nil, false, errFix},
		{"hidden characters", "a\n", []models.ModelsDiffHunk{hunk("@@ -1 +1 @@", diffLine(1, 1, "a"), diffLine(0, 1, "a \u202e b"))}, nil, nil, false, errFix},
		{"unknown line mode", "a\n", []models.ModelsDiffHunk{hunk("@@ -1 +1 @@", diffLine(7, 1, "a"))}, nil, nil, false, errFix},
		{"changes nothing", "a\n", []models.ModelsDiffHunk{hunk("@@ -1 +1 @@", diffLine(2, 1, "a"))}, nil, nil, false, errFix},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, checked, err := hunkEdits(tt.text, tt.hunks, tt.moved)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantChecked, checked)
		})
	}
}

func TestCheckFixPath(t *testing.T) {
	tests := []struct {
		path    string
		wantErr error
	}{
		{"src/app.py", nil},
		{".github/workflows/ci.yml", nil},
		{"", errFix},
		{"../x", errFix},
		{"/etc/passwd", errFix},
		{"a/../b", errFix},
		{`a\b`, errFix},
		{"C:/x", errFix},
		{"file.txt:stream", errFix},
		{".git/hooks/pre-commit", errFix},
		{"a/.GIT. /config", errFix},
		{"git~1/config", errFix},
		{"a\u200bb", errFix},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			require.ErrorIs(t, checkFixPath(tt.path), tt.wantErr)
		})
	}
}
