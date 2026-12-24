package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/client"
	mcpgo "github.com/mark3labs/mcp-go/mcp"

	climcp "github.com/nullify-platform/cli/internal/mcp"
)

// checkMCPBinary starts bin's MCP server over stdio with every tool set and
// checks its tools.
func checkMCPBinary(ctx context.Context, bin string, snapshot []climcp.ToolEntry, token string, timeout time.Duration, fixtureSets ...mcpReadFixtures) ([]Result, error) {
	c, err := client.NewStdioMCPClient(bin, nil, "mcp", "serve", "--tools", string(climcp.ToolSetAll))
	if err != nil {
		return nil, err
	}
	defer c.Close()

	// The server's log can hold response text, so it is read and dropped.
	if stderr, ok := client.GetStderr(c); ok {
		go func() { _, _ = io.Copy(io.Discard, stderr) }()
	}

	return checkMCP(ctx, c, snapshot, token, timeout, fixtureSets...)
}

// checkMCP checks that the server serves every tool of the all set in
// snapshot, and calls every tool marked read-only that needs no argument or
// has a validated fixture. The tools of the selfhosted sets are not in the
// all set: they act on a cluster, not on the API.
func checkMCP(ctx context.Context, c *client.Client, snapshot []climcp.ToolEntry, token string, timeout time.Duration, fixtureSets ...mcpReadFixtures) ([]Result, error) {
	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	init := mcpgo.InitializeRequest{}
	init.Params.ProtocolVersion = mcpgo.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcpgo.Implementation{Name: "nullify-compat", Version: "1"}
	if _, err := c.Initialize(initCtx, init); err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}

	tools, err := listTools(initCtx, c)
	if err != nil {
		return nil, fmt.Errorf("list tools: %w", err)
	}

	served := map[string]mcpgo.Tool{}
	for _, t := range tools {
		served[t.Name] = t
	}
	var fixtures mcpReadFixtures
	if len(fixtureSets) > 0 {
		fixtures = fixtureSets[0]
	}
	if err := validateMCPReadFixtures(fixtures, snapshot, served); err != nil {
		return nil, err
	}
	var results []Result
	for _, want := range snapshot {
		if !inAllSet(want) {
			continue
		}
		if _, ok := served[want.Name]; !ok {
			results = append(results, Result{Name: want.Name, Kind: kindMCPSurface, Status: statusFail, Error: "in the tool snapshot but not served"})
		}
	}

	annotations := map[string]string{}
	for _, e := range snapshot {
		annotations[e.Name] = e.Annotation
	}
	slices.SortFunc(tools, func(a, b mcpgo.Tool) int { return strings.Compare(a.Name, b.Name) })
	for _, t := range tools {
		args, hasFixture := fixtures[t.Name]
		if reason := toolSkipReason(t, annotations); reason != "" && !hasFixture {
			results = append(results, Result{Name: t.Name, Kind: kindMCPTool, Status: statusSkip, Error: reason})
			continue
		}
		result := callTool(ctx, c, t.Name, token, timeout, args)
		if hasFixture && result.Status != statusPass {
			result.Error = "fixture read tool failed"
		}
		results = append(results, result)
	}
	return results, nil
}

// inAllSet reports whether the all tool set, which the check serves, has the
// tool. An entry with no tool sets counts as in it.
func inAllSet(e climcp.ToolEntry) bool {
	return len(e.Sets) == 0 || slices.Contains(e.Sets, string(climcp.ToolSetAll))
}

func listTools(ctx context.Context, c *client.Client) ([]mcpgo.Tool, error) {
	var tools []mcpgo.Tool
	req := mcpgo.ListToolsRequest{}
	for {
		page, err := c.ListTools(ctx, req)
		if err != nil {
			return nil, err
		}
		tools = append(tools, page.Tools...)
		if page.NextCursor == "" {
			return tools, nil
		}
		req.Params.Cursor = page.NextCursor
	}
}

// replacedTools are the tools that only name the command that replaced them.
var replacedTools = []string{"nullify_create_sandbox", "nullify_get_sandbox_diff", "nullify_list_sandboxes"}

// toolSkipReason returns why a tool is not called, "" when it is called. A
// tool is called only when the server marks it read-only and the snapshot, if
// it lists the tool, agrees.
func toolSkipReason(t mcpgo.Tool, annotations map[string]string) string {
	readOnly := t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
	if annotation, ok := annotations[t.Name]; ok && annotation != "read-only" {
		readOnly = false
	}
	switch {
	case slices.Contains(replacedTools, t.Name):
		return "replaced by a command: always gives an error"
	case !readOnly:
		return "not read-only: never called"
	case len(t.InputSchema.Required) > 0:
		return "needs arguments: " + strings.Join(t.InputSchema.Required, ",")
	}
	return ""
}

func callTool(ctx context.Context, c *client.Client, name, token string, timeout time.Duration, argumentSets ...map[string]any) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req := mcpgo.CallToolRequest{}
	req.Params.Name = name
	req.Params.Arguments = map[string]any{}
	if len(argumentSets) > 0 && argumentSets[0] != nil {
		req.Params.Arguments = argumentSets[0]
	}

	start := time.Now()
	res, err := c.CallTool(ctx, req)
	result := Result{Name: name, Kind: kindMCPTool, DurationMS: time.Since(start).Milliseconds()}

	switch {
	case err != nil:
		result.Status = statusFail
		result.Error = sanitize(err.Error(), token)
	case res == nil:
		result.Status = statusFail
		result.Error = "tool returned no result"
	case res.IsError:
		text := toolText(res)
		result.Status = statusFail
		result.HTTPStatus = httpStatusOf(text)
		result.Error = sanitize(text, token)
	default:
		result.Status = statusPass
	}
	return result
}

func toolText(res *mcpgo.CallToolResult) string {
	var parts []string
	for _, content := range res.Content {
		if text, ok := mcpgo.AsTextContent(content); ok {
			parts = append(parts, text.Text)
		}
	}
	return strings.Join(parts, " ")
}
