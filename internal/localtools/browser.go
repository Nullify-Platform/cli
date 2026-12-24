package localtools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/permissions"
)

const browserToolPrefix = "browser_"

// Browser runs the browser tools. agentbrowser.Browser implements it.
type Browser interface {
	Call(ctx context.Context, name string, input json.RawMessage) (agentbrowser.Result, error)
}

// browserSpecs returns the browser tools whose result is text, because the result of a local tool is text.
func browserSpecs() []toolSpec {
	var out []toolSpec
	for _, t := range agentbrowser.Tools() {
		if t.TextOnly {
			out = append(out, toolSpec{t.Name, t.Description, string(t.Schema)})
		}
	}
	return out
}

type browserTool struct {
	tool agentbrowser.Tool
	raw  json.RawMessage
}

func newBrowserTool(name string) (tool, bool) {
	t, ok := agentbrowser.Lookup(name)
	return &browserTool{tool: t}, ok && t.TextOnly
}

func (t *browserTool) request(_ *executorImpl, raw json.RawMessage) (permissions.Request, error) {
	t.raw = raw
	return permissions.Request{Tool: permissions.ToolBrowser, Command: t.tool.Name, Change: t.tool.Asks}, nil
}

func (t *browserTool) prepare(_ context.Context, x *executorImpl, _ permissions.Decision) (preparedCall, error) {
	action := strings.ReplaceAll(strings.TrimPrefix(t.tool.Name, browserToolPrefix), "_", " ")
	input := displaySafe(string(t.raw), false)
	if len(input) > maxShellCommand {
		return preparedCall{}, fmt.Errorf("%w: the input is over %d bytes, so the user cannot see all of it", ErrInvalidInput, maxShellCommand)
	}
	return preparedCall{
		preview: Preview{Kind: PreviewShell, Title: "Use the browser: " + action, Subject: input, Label: cutRunes("Browser("+action+")", labelMaxRunes)},
		run: func(ctx context.Context, _ func(string)) Result {
			res, err := x.env.Browser.Call(ctx, t.tool.Name, t.raw)
			if err != nil {
				return errorResult(fmt.Errorf("local_%s: %w", t.tool.Name, err))
			}
			return okResult(res.Text, "Browser: "+action)
		},
	}, nil
}
