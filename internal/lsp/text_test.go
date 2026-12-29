package lsp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPathOfURI(t *testing.T) {
	tests := []struct {
		name, uri string
		windows   bool
		want      string
		back      string
	}{
		{"unix", "file:///home/me/app/main.go", false, "/home/me/app/main.go", "file:///home/me/app/main.go"},
		{"unix, escaped", "file:///home/me/a%20b/%C3%A9%23.go", false, "/home/me/a b/é#.go", "file:///home/me/a%20b/%C3%A9%23.go"},
		{"unix, dots", "file:///home/me/../you/x", false, "/home/you/x", "file:///home/you/x"},
		{"unix, other host", "file://server/share/x", false, "", "file:///"},
		{"windows, VS Code form", "file:///c%3A/src/main.go", true, "C:/src/main.go", "file:///C:/src/main.go"},
		{"windows, plain form", "file:///C:/src/main.go", true, "C:/src/main.go", "file:///C:/src/main.go"},
		{"windows, drive", "file:///d:/", true, "D:/", "file:///D:/"},
		{"windows, share", "file://server/share/a%20b.go", true, "//server/share/a b.go", "file://server/share/a%20b.go"},
		{"windows, no drive", "file:///src/main.go", true, "", "file:///"},
		{"unsaved", "untitled:Untitled-1", false, "", "file:///"},
		{"not a URI", "%zz", false, "", "file:///"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pathOfURI(tt.uri, tt.windows)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.back, uriOfPath(got))
		})
	}
}

func TestWithin(t *testing.T) {
	tests := []struct {
		dir, path string
		windows   bool
		want      bool
	}{
		{"/a/b", "/a/b/c.go", false, true},
		{"/a/b", "/a/b", false, true},
		{"/a/b", "/a/bc/d.go", false, false},
		{"/", "/x", false, true},
		{"/a/B", "/a/b/c", false, false},
		{"C:/Src", "c:/src/x.go", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.dir+" "+tt.path, func(t *testing.T) {
			require.Equal(t, tt.want, within(tt.dir, tt.path, tt.windows))
		})
	}
}

func TestLineRange(t *testing.T) {
	tests := []struct {
		name       string
		text       string
		start, end int
		want       Range
	}{
		{"indent", "a\n\t  b c\n", 1, 1, Range{Position{1, 3}, Position{1, 6}}},
		{"characters of two units", "  \"😀é漢\"", 0, 0, Range{Position{0, 2}, Position{0, 8}}},
		{"windows line ends", "one\r\ntwo\r\nthree", 0, 1, Range{Position{0, 0}, Position{1, 3}}},
		{"old Mac line ends", "one\rtwo\rthree", 1, 1, Range{Position{1, 0}, Position{1, 3}}},
		{"after the end", "one\ntwo", 9, 12, Range{Position{1, 0}, Position{1, 3}}},
		{"empty document", "", 0, 0, Range{}},
		{"end before start", "one\ntwo", 1, 0, Range{Position{1, 0}, Position{1, 3}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, lineRange(splitLines(normalizeText(tt.text)), tt.start, tt.end))
		})
	}
}

func TestAlignLines(t *testing.T) {
	tests := []struct {
		name, from, to string
		want           []int
	}{
		{"same", "a b c", "a b c", []int{0, 1, 2}},
		{"inserted above", "a b c", "x y a b c", []int{2, 3, 4}},
		{"changed line", "a b c", "a B c", []int{0, -1, 2}},
		{"removed line", "a b c", "a c", []int{0, -1, 1}},
		{"repeated lines", "} a } b }", "} new } a } b }", []int{0, 3, 4, 5, 6}},
		{"moved line", "a b c d", "b c d a", []int{-1, 0, 1, 2}},
		{"all new", "a b", "x y", []int{-1, -1}},
		{"emptied", "a b", "", []int{-1, -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, alignLines(strings.Split(tt.from, " "), strings.Split(tt.to, " ")))
		})
	}
}

func TestAlignLinesIgnoresIndent(t *testing.T) {
	require.Equal(t, []int{0, 1, 2}, alignLines([]string{"if x {", "run()", "}"}, []string{"  if x {", "\t\trun() ", "  }"}))
}
