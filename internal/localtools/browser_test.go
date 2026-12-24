package localtools

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/permissions"
)

// fakeBrowser records the browser calls that ran.
type fakeBrowser struct{ calls []string }

func (b *fakeBrowser) Call(_ context.Context, name string, input json.RawMessage) (agentbrowser.Result, error) {
	b.calls = append(b.calls, name+string(input))
	return agentbrowser.Result{Text: "the page"}, nil
}

func TestBrowserToolsAreDeclaredWithABrowserOnly(t *testing.T) {
	files := []string{"read", "write", "edit", "glob", "grep", "shell"}
	tests := []struct {
		name string
		env  Env
		want []string
	}{
		{name: "a laptop", env: Env{OS: "linux"}, want: files},
		{name: "a sandbox", env: Env{OS: "linux", Browser: &fakeBrowser{}}, want: append(append([]string{}, files...),
			"browser_open_app", "browser_navigate", "browser_snapshot", "browser_click", "browser_type", "browser_press", "browser_select_tab", "browser_evaluate")},
		{name: "a review", env: Env{OS: "linux", ReadOnly: true, Browser: &fakeBrowser{}}, want: []string{"read", "glob", "grep"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var names []string
			for _, d := range Definitions(tt.env) {
				names = append(names, d.Name)
			}
			require.Equal(t, tt.want, names)
		})
	}
}

func TestBrowserAsksOnlyToReachPastTheApp(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input string
		want  Outcome
		calls []string
	}{
		{name: "open the app", tool: "browser_open_app", input: `{"port":3000}`, want: OutcomeOK, calls: []string{`browser_open_app{"port":3000}`}},
		{name: "click", tool: "browser_click", input: `{"ref":"e4"}`, want: OutcomeOK, calls: []string{`browser_click{"ref":"e4"}`}},
		{name: "another site, with nobody to approve", tool: "browser_navigate", input: `{"url":"https://example.com"}`, want: OutcomeDenied},
		{name: "a script, with nobody to approve", tool: "browser_evaluate", input: `{"expression":"1"}`, want: OutcomeDenied},
		{name: "a screenshot, which is an image", tool: "browser_screenshot", input: `{}`, want: OutcomeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			browser := &fakeBrowser{}
			x, _ := newTestExecutor(t, fixture{mode: permissions.ModeDefault, browser: browser})

			got := x.Handle(t.Context(), Call{ID: "call-1", Name: tt.tool, Input: json.RawMessage(tt.input)}, nil, nil)

			require.Equal(t, tt.want, got.Outcome)
			require.Equal(t, tt.calls, browser.calls)
		})
	}
}
