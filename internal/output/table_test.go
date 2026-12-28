package output

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteTableSanitises(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{
			name: "clipboard write and screen clear in a title",
			data: `[{"id":"1","title":"x\u001b]52;c;ZWNobyBwd25lZA==\u0007\u001b[2J"}]`,
			want: "ID  TITLE\n1   x\n",
		},
		{
			name: "colour sequence",
			data: `[{"id":"1","title":"\u001b[31mred\u001b[0m"}]`,
			want: "ID  TITLE\n1   red\n",
		},
		{
			name: "tab and newline keep the layout",
			data: `[{"id":"1","title":"a\tb\nc"}]`,
			want: "ID  TITLE\n1   a b c\n",
		},
		{
			name: "bidi override and zero width space",
			data: `[{"id":"1","title":"user\u202egnp.exe\u200b"}]`,
			want: "ID  TITLE\n1   usergnp.exe\n",
		},
		{
			name: "c1 control and bell",
			data: `[{"id":"1","title":"a\u009bb\u0007c"}]`,
			want: "ID  TITLE\n1   abc\n",
		},
		{
			name: "long cell is cut",
			data: `[{"id":"1","title":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`,
			want: "ID  TITLE\n1   aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\u2026\n",
		},
		{
			name: "clipboard write and screen clear in a column key",
			data: `[{"id":"1","x\u001b]52;c;aGVsbG8=\u0007\u001b[2J":"v"}]`,
			want: "ID  X\n1   v\n",
		},
		{
			name: "escape sequence in a key",
			data: `{"x\u001b[2J":"v"}`,
			want: "KEY  VALUE\nx    v\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.ErrorIs(t, writeTable(&buf, []byte(tt.data), Table{}), nil)
			require.Equal(t, tt.want, buf.String())
		})
	}
}

func TestWriteTableRows(t *testing.T) {
	findings := Table{
		Rows: "findings",
		Columns: []Column{
			{Header: "id", Fields: []string{"id"}},
			{Header: "title", Fields: []string{"aiTitle", "title"}},
			{Header: "location", Fields: []string{"filePath", "packageFilePath"}, Line: "startLine"},
		},
		Summary: func(doc map[string]any) string { return "Showing 2 findings" },
	}
	record := Table{
		Object: "finding",
		Record: []Column{
			{Header: "ID", Fields: []string{"id"}},
			{Header: "Title", Fields: []string{"title"}},
			{Header: "Ticket", Fields: []string{"ticket"}},
		},
	}

	tests := []struct {
		name  string
		data  string
		table Table
		want  string
	}{
		{
			name:  "rows from a field with fallbacks and a line",
			data:  `{"findings":[{"id":"a","aiTitle":"AI","title":"T","filePath":"x.go","startLine":4},{"id":"b","title":"T2","packageFilePath":"go.mod","startLine":0}],"total":2}`,
			table: findings,
			want:  "ID  TITLE  LOCATION\na   AI     x.go:4\nb   T2     go.mod\nShowing 2 findings\n",
		},
		{
			name:  "an amount of credits",
			data:  `[{"name":"bugfix","budget":3500000}]`,
			table: Table{Columns: []Column{{Header: "name", Fields: []string{"name"}}, {Header: "budget", Fields: []string{"budget"}, Credits: true}}},
			want:  "NAME    BUDGET\nbugfix  3.5\n",
		},
		{
			name:  "no rows",
			data:  `{"findings":[],"total":0}`,
			table: findings,
			want:  "No results\nShowing 2 findings\n",
		},
		{
			name:  "record skips empty fields",
			data:  `{"finding":{"id":"a","title":"T","ticket":null},"version":"v"}`,
			table: record,
			want:  "ID     a\nTitle  T\n",
		},
		{
			name:  "single array field shows rows",
			data:  `{"repositories":[{"name":"api","id":"01H","nested":{"a":1}},{"name":"web","id":"01J"}],"numItems":2}`,
			table: Table{},
			want:  "ID   NAME\n01H  api\n01J  web\n",
		},
		{
			name:  "two array fields show keys",
			data:  `{"a":[1],"b":[2]}`,
			table: Table{},
			want:  "KEY  VALUE\na    [1 items]\nb    [1 items]\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			require.ErrorIs(t, writeTable(&buf, []byte(tt.data), tt.table), nil)
			require.Equal(t, tt.want, buf.String())
		})
	}
}

func TestRedactSignedURLs(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "s3 presigned url with a session token",
			in:   "https://b.s3.amazonaws.com/k.json?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIA%2F1&X-Amz-Security-Token=tok&X-Amz-Signature=abc",
			want: "https://b.s3.amazonaws.com/k.json?[signed query removed]",
		},
		{
			name: "gcs signed url",
			in:   "see https://storage.googleapis.com/b/o?X-Goog-Signature=ab&X-Goog-Credential=c here",
			want: "see https://storage.googleapis.com/b/o?[signed query removed] here",
		},
		{
			name: "azure sas url",
			in:   "https://a.blob.core.windows.net/c/b?sv=2020&sig=abc",
			want: "https://a.blob.core.windows.net/c/b?[signed query removed]",
		},
		{
			name: "plain url kept",
			in:   "https://app.nullify.ai/findings?type=sast&page=2",
			want: "https://app.nullify.ai/findings?type=sast&page=2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, RedactSignedURLs(tt.in))
		})
	}
}
