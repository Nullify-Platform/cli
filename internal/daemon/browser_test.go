//go:build !windows

package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// claude-code gets the browser of a sandbox guest over MCP. It runs the tools
// that stay in the app under test without asking, and no tool that acts while
// a person controls the session.
func TestGuestBrowserToolsReachClaudeCode(t *testing.T) {
	fakeClaude(t)
	srv, host, _ := newLinkTestServer(t)
	browser, err := srv.startGuestBrowser(filepath.Join(t.TempDir(), "no-chromium"), "work-1")
	require.NoError(t, err)
	t.Cleanup(browser.stop)
	srv.browser = browser
	_, err = srv.CreateSession(CreateSessionRequest{ID: "work-1", Agent: "claude-code", WorkDir: t.TempDir()})
	require.NoError(t, err)
	dir := filepath.Join(srv.baseDir, "sessions", "work-1")

	var settings struct {
		Permissions struct {
			Allow []string `json:"allow"`
		} `json:"permissions"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "claude-hooks.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &settings))
	require.Equal(t, []string{
		"mcp__nullify-browser__browser_open_app", "mcp__nullify-browser__browser_snapshot", "mcp__nullify-browser__browser_click", "mcp__nullify-browser__browser_type",
		"mcp__nullify-browser__browser_press", "mcp__nullify-browser__browser_select_tab", "mcp__nullify-browser__browser_screenshot",
	}, settings.Permissions.Allow)

	var config struct {
		MCPServers map[string]claudeMCPServer `json:"mcpServers"`
	}
	raw, err = os.ReadFile(filepath.Join(dir, "claude-channel.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &config))
	c, err := client.NewStreamableHttpClient(config.MCPServers[browserMCPName].URL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Start(t.Context()))
	_, err = c.Initialize(t.Context(), mcp.InitializeRequest{Params: mcp.InitializeParams{ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION}})
	require.NoError(t, err)

	owner := agentwire.Actor{UserID: "user-1"}
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{name: "a person took the session over", command: agentwire.CommandTakeover, want: agentbrowser.ErrTakenOver.Error()},
		{name: "the person gave it back", command: agentwire.CommandRelease, want: agentbrowser.ErrNotStarted.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _ := host.Command(t.Context(), "work-1", agentwire.Command{Kind: tt.command, Actor: owner})
			require.Empty(t, code)

			res, err := c.CallTool(t.Context(), mcp.CallToolRequest{Params: mcp.CallToolParams{Name: "browser_open_app", Arguments: map[string]any{"port": 3000}}})

			require.NoError(t, err)
			require.True(t, res.IsError)
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, tt.want)
		})
	}
}

func TestLinkHostReportsOnlyTheSessionsOwnBrowser(t *testing.T) {
	fakeClaude(t)
	srv, host, _ := newLinkTestServer(t)
	browser, err := srv.startBrowser(filepath.Join(t.TempDir(), "chromium"), "with-browser", "", false)
	require.NoError(t, err)
	srv.browsers.Store("with-browser", browser)
	t.Cleanup(func() { srv.stopSessionBrowser("with-browser") })

	for _, id := range []string{"with-browser", "without-browser"} {
		_, err := srv.CreateSession(CreateSessionRequest{ID: id, Agent: "claude-code", WorkDir: t.TempDir()})
		require.NoError(t, err)
	}

	sessions := host.Sessions()
	require.Len(t, sessions, 2)
	for _, session := range sessions {
		require.Equal(t, session.LocalID == "with-browser", session.Browser)
	}
}

func TestLinkedProvidersHaveSeparateBrowsersAndPrivateShells(t *testing.T) {
	fakeClaude(t)
	fakeCodex(t)
	srv, host, store := newLinkTestServer(t)
	launcher := &agentlink.ChromeLauncher{Path: filepath.Join(t.TempDir(), "chromium")}
	srv.mu.Lock()
	srv.links = NewLinkSupervisor(srv, store, "test", launcher, nil)
	srv.mu.Unlock()
	for _, agent := range []string{"claude-code", "codex"} {
		_, err := srv.CreateSession(CreateSessionRequest{ID: agent, Agent: agent, WorkDir: t.TempDir(), shellOwner: "owner", LinkInstance: testInstance})
		require.NoError(t, err)
		t.Cleanup(func() { srv.stopSessionBrowser(agent) })
		require.NotNil(t, srv.sessionBrowser(agent))
		_, err = host.OpenShell(t.Context(), agent, "other", "1", func([]byte) {}, func() {})
		require.ErrorIs(t, err, ErrNoWorkspace)
	}
	require.NotSame(t, srv.sessionBrowser("claude-code"), srv.sessionBrowser("codex"))
	listed := host.Sessions()
	require.Len(t, listed, 2)
	for _, session := range listed {
		require.True(t, session.Browser)
		require.Equal(t, shellsSupported, session.MachineShell)
		require.Equal(t, session.LocalID == "claude-code", session.Terminal)
	}
}
