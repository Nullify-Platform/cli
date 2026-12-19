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

func TestMarkdownRendererLRUBounded(t *testing.T) {
	r := &Renderer{Theme: NewTheme(true)}
	for _, w := range []int{60, 70, 80, 90, 100, 110, 80, 120} {
		_ = r.Render(AnswerItem{Markdown: "**hello** `world`"}, w)
		r.mu.Lock()
		n := len(r.markdown)
		r.mu.Unlock()
		if n > maxMarkdownCache {
			t.Fatalf("cache grew past %d entries: got %d", maxMarkdownCache, n)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.markdown) != maxMarkdownCache {
		t.Fatalf("expected %d cached widths, got %d", maxMarkdownCache, len(r.markdown))
	}
	// Most recent widths should be 118, 78, 108, 98 (width-2 for plain markdown <= 98, or width-2 for AnswerItem).
	// Specifically 120->98 (capped at 98 -> 96), 80->78, 110->96, 100->96 etc. Test with table markdown to avoid 98 cap.
	r2 := &Renderer{Theme: NewTheme(true)}
	for _, w := range []int{60, 70, 80, 90, 70, 100} {
		_ = r2.Render(AnswerItem{Markdown: "| a | b |\n| - | - |\n| 1 | 2 |"}, w)
	}
	r2.mu.Lock()
	defer r2.mu.Unlock()
	want := []int{98, 68, 88, 78}
	if len(r2.markdown) != len(want) {
		t.Fatalf("expected %d entries, got %d", len(want), len(r2.markdown))
	}
	for i, w := range want {
		if r2.markdown[i].width != w {
			t.Fatalf("lru[%d] = %d, want %d", i, r2.markdown[i].width, w)
		}
	}
}
