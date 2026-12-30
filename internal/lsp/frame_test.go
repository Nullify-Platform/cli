package lsp

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFrameReader(t *testing.T) {
	type step struct {
		body string
		err  error
	}
	tests := []struct {
		name  string
		input string
		want  []step
	}{
		{"two messages", "Content-Length: 2\r\n\r\n{}Content-Length: 4\r\n\r\nnull", []step{{body: "{}"}, {body: "null"}, {err: io.EOF}}},
		{"other header and case", "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\ncontent-length: 2\r\n\r\n{}", []step{{body: "{}"}, {err: io.EOF}}},
		{"bytes, not characters", "Content-Length: 6\r\n\r\n\"é漢\"", []step{{body: "\"é漢"}, {err: io.EOF}}},
		{"no length", "X: 1\r\n\r\nContent-Length: 2\r\n\r\n{}", []step{{err: errBadFrame}, {body: "{}"}, {err: io.EOF}}},
		{"negative length", "Content-Length: -5\r\n\r\nContent-Length: 2\r\n\r\n{}", []step{{err: errBadFrame}, {body: "{}"}, {err: io.EOF}}},
		{"length is no number", "Content-Length: many\r\n\r\nContent-Length: 2\r\n\r\n{}", []step{{err: errBadFrame}, {body: "{}"}, {err: io.EOF}}},
		{"too large", "Content-Length: 11\r\n\r\n{\"a\":12345}Content-Length: 2\r\n\r\n{}", []step{{err: errFrameTooLarge}, {body: "{}"}, {err: io.EOF}}},
		{"garbage before a header", "{\"broken\nContent-Length: 2\r\n\r\n{}", []step{{body: "{}"}, {err: io.EOF}}},
		{"garbage on the line of a header", "{}}}Content-Length: 2\r\n\r\n{}", []step{{body: "{}"}, {err: io.EOF}}},
		{"very long header", strings.Repeat("x", 40<<10) + "\r\n\r\nContent-Length: 2\r\n\r\n{}", []step{{err: errBadFrame}, {body: "{}"}, {err: io.EOF}}},
		{"cut off body", "Content-Length: 9\r\n\r\n{}", []step{{err: io.EOF}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := newFrameReader(strings.NewReader(tt.input), 10)
			for _, want := range tt.want {
				body, err := reader.next()
				require.ErrorIs(t, err, want.err)
				require.Equal(t, want.body, string(body))
			}
		})
	}
}
