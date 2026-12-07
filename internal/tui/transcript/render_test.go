package transcript

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/charmbracelet/x/exp/golden"

	"github.com/nullify-platform/cli/internal/chat"
)

func TestRender(t *testing.T) {
	tests := []struct {
		name    string
		item    Item
		color   bool
		verbose bool
	}{
		{name: "user", item: UserItem{Text: "fix the SQL injection in api/users.go"}},
		{
			name: "answer with link and image",
			item: AnswerItem{Markdown: "## Result\n\nThree **critical** findings. See [the dashboard](https://app.nullify.ai/findings).\n\n" +
				"![chart](https://evil.example/pixel.png)\n\n- `api/users.go:42` SQL injection\n- `api/auth.go:7` hard-coded key"},
		},
		{name: "answer with colour", item: AnswerItem{Markdown: "Done: **2** files changed."}, color: true},
		{
			name: "answer with encoded escape codes",
			item: AnswerItem{Markdown: "hello &#x1b;]0;PWNED&#x07; world `code &#x1b;[31m` &#27[2J &#X1B;]52;c;ZXZpbA==&#7 bell&#007;\n\n" +
				"&amp;#x1b; stays text, &#x41; is A"},
			color: true,
		},
		{
			name:  "answer with unsafe links",
			item:  AnswerItem{Markdown: "[run](javascript:alert(1)) [open](file:///etc/passwd) [docs](https://docs.nullify.ai)"},
			color: true,
		},
		{
			name: "edit with diff",
			item: ToolItem{Name: "Update(main.go)", Summary: "Added 1 line, removed 1 line", Detail: []DetailLine{
				{Kind: DetailContext, Line: 3, Text: "func main() {"},
				{Kind: DetailDel, Line: 4, Text: `	fmt.Println("hi")`},
				{Kind: DetailAdd, Line: 4, Text: `	fmt.Println("hello")`},
				{Kind: DetailContext, Line: 5, Text: "}"},
			}},
		},
		{
			name: "long output is cut",
			item: ToolItem{Name: "Bash(go test ./...)", Summary: "exit code 0", Detail: []DetailLine{
				{Text: "ok  a"}, {Text: "ok  b"}, {Text: "ok  c"}, {Text: "ok  d"}, {Text: "ok  e"}, {Text: "ok  f"}, {Text: "ok  g"}, {Text: "ok  h"},
			}},
		},
		{
			name: "long output in verbose mode",
			item: ToolItem{Name: "Bash(go test ./...)", Summary: "exit code 0", Detail: []DetailLine{
				{Text: "ok  a"}, {Text: "ok  b"}, {Text: "ok  c"}, {Text: "ok  d"}, {Text: "ok  e"}, {Text: "ok  f"}, {Text: "ok  g"},
			}},
			verbose: true,
		},
		{name: "failed server tool with escape codes", item: ToolItem{Name: "Search findings\x1b[2J", Summary: "\x1b]52;c;ZXZpbA==\x07timed out", Failed: true, Nested: true}},
		{
			name: "cards",
			item: CardsItem{Cards: []chat.AnswerCard{{
				Severity: "critical",
				Headline: "SQL injection in api/users.go",
				Facts:    []chat.AnswerFact{{Label: "Repository", Value: "acme/payments"}, {Label: "Exposed", Value: "yes"}},
				Body:     "User input reaches a raw query.",
				Actions:  []chat.AnswerAction{{Label: "Open", URL: "https://app.nullify.ai/f/1"}, {Label: "Bad", URL: "javascript:alert(1)"}},
				Options:  []string{"Fix it", "Open a ticket"},
				CTA:      "Ask me to fix it\x1b[2J",
			}}},
		},
		{
			name: "result cards",
			item: ResultCardsItem{Cards: []chat.ResultCard{
				{Type: "ticketCreated", Data: json.RawMessage(`{"ticketKey":"SEC-12","url":"https://acme.atlassian.net/browse/SEC-12"}`)},
				{Type: "somethingNew", Data: json.RawMessage(`{}`)},
			}},
		},
		{name: "error notice", item: NoticeItem{Kind: NoticeError, Text: "Could not send the result to Nullify"}},
		{name: "done", item: DoneItem{Verb: "Hardened", Elapsed: 72 * time.Second, At: time.Date(2026, 12, 6, 10, 12, 0, 0, time.UTC)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Renderer{Theme: NewTheme(tt.color), Verbose: tt.verbose}

			golden.RequireEqual(t, r.Render(tt.item, 80))
		})
	}
}
