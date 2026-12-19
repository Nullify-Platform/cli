package main

import (
	"context"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"time"

	"github.com/mark3labs/mcp-go/client"

	climcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/mcpremote"
)

const targetBridge = "bridge"

var errBridgeNeedsURL = errors.New("--mcp-bridge requires --mcp-url")

var relayHTTPStatus = regexp.MustCompile(`\(HTTP (\d{3})\)`)

// checkBridgeMCP starts bin's relay to the MCP server at u ('mcp serve
// --remote') over stdio and runs the same checks as for the CLI's server.
// The relay gets the token only in its environment, and no CLI login token.
// Each result has the bridge target.
func checkBridgeMCP(ctx context.Context, bin string, u *url.URL, snapshot []climcp.ToolEntry, token string, timeout time.Duration, fixtures mcpReadFixtures) []Result {
	results, err := connectBridge(ctx, bin, u, snapshot, token, timeout, fixtures)
	if err != nil {
		text := sanitize(err.Error(), token)
		result := Result{Name: "nullify mcp serve --remote", Kind: kindMCPSurface, Status: statusFail, Error: text}
		if m := relayHTTPStatus.FindStringSubmatch(text); m != nil {
			result.HTTPStatus, _ = strconv.Atoi(m[1])
		}
		results = append(results, result)
	}
	for i := range results {
		results[i].Target = targetBridge
	}
	return results
}

func connectBridge(ctx context.Context, bin string, u *url.URL, snapshot []climcp.ToolEntry, token string, timeout time.Duration, fixtures mcpReadFixtures) ([]Result, error) {
	env := []string{"NULLIFY_TOKEN=", mcpremote.StaticTokenEnv + "=" + token}
	c, err := client.NewStdioMCPClient(bin, env, "mcp", "serve", "--remote", "--remote-url", u.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()

	// The relay's log can hold response text, so it is read and dropped.
	if stderr, ok := client.GetStderr(c); ok {
		go func() { _, _ = io.Copy(io.Discard, stderr) }()
	}

	return checkMCP(ctx, c, snapshot, token, timeout, fixtures)
}
