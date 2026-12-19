package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"

	climcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/nullify-platform/cli/internal/mcpremote"
)

// fakeRelayCLI acts as 'nullify mcp serve --remote' with the real relay. It
// accepts the test server's loopback origin, or with
// COMPAT_RELAY_NULLIFY_HOSTS=1 only the CLI's own host policy.
func fakeRelayCLI() int {
	token := os.Getenv(mcpremote.StaticTokenEnv)
	if os.Getenv("NULLIFY_TOKEN") != "" || token == "" {
		return 3
	}
	for _, arg := range os.Args {
		if strings.Contains(arg, token) {
			return 3
		}
	}

	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.Bool("remote", false, "")
	remoteURL := flags.String("remote-url", "", "")
	if err := flags.Parse(os.Args[3:]); err != nil {
		return 2
	}

	allowed := func(u *url.URL) error {
		if u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
			return errors.New("not the test server")
		}
		return nil
	}
	if os.Getenv("COMPAT_RELAY_NULLIFY_HOSTS") == "1" {
		allowed = mcpremote.NullifyHosts
	}
	u, err := mcpremote.ParseServerURL(*remoteURL, allowed)
	if err != nil {
		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		return 1
	}
	c := &mcpremote.Client{
		Server:      u,
		Allowed:     allowed,
		HTTP:        mcpremote.NewHTTPClient(10 * time.Second),
		Store:       mcpremote.Store{Path: filepath.Join(os.TempDir(), "compat-relay-unused.json")},
		StaticToken: token,
		OpenBrowser: func(string) error { return errors.New("no browser in the compat check") },
		Prompt:      os.Stderr,
	}
	relay := &mcpremote.Relay{Client: c, In: os.Stdin, Out: os.Stdout, Log: os.Stderr}
	if err := relay.Run(context.Background()); err != nil {
		return 5
	}
	return 0
}

func TestRunRefusesBridgeWithoutHostedURL(t *testing.T) {
	cfg := config{host: "acme.nullify.ai", token: testToken, parallel: 1, mcpBridge: true, mcpToken: hostedTestToken, bin: "/nonexistent/cli"}
	_, err := run(t.Context(), cfg)
	require.ErrorIs(t, err, errBridgeNeedsURL)

	cfg = config{host: "acme.nullify.ai", token: testToken, parallel: 1, mcpBridge: true, mcpURL: "https://mcp.nullify.ai/mcp", bin: "/nonexistent/cli"}
	_, err = run(t.Context(), cfg)
	require.ErrorIs(t, err, errMissingHostedToken)
}

func TestRunBridgeReport(t *testing.T) {
	var writes atomic.Int32
	s := server.NewMCPServer("fake", "1", server.WithToolCapabilities(true))
	s.AddTool(mcpgo.NewTool("fixture_read", mcpgo.WithReadOnlyHintAnnotation(true)), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText("[]"), nil
	})
	s.AddTool(mcpgo.NewTool("fixture_write", mcpgo.WithReadOnlyHintAnnotation(false)), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		writes.Add(1)
		return mcpgo.NewToolResultText("{}"), nil
	})
	var badAuth atomic.Int32
	hosted := hostedServer(t, s, &badAuth)

	t.Setenv("COMPAT_FAKE_MCP_READ", "1")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "https://unused.invalid")
	t.Setenv("NULLIFY_TOKEN", shapeToken)
	t.Setenv("COMPAT_PARENT_SECRET", "")
	dir := t.TempDir()
	surface := filepath.Join(dir, "surface.tsv")
	tools := filepath.Join(dir, "tools.tsv")
	require.NoError(t, os.WriteFile(surface, []byte("nullify\t\t\t\tactive\n"), 0600))
	require.NoError(t, os.WriteFile(tools, []byte(climcp.FormatToolSurface([]climcp.ToolEntry{{Name: "fixture_read", Annotation: "read-only", Sets: []string{"all"}}})), 0600))

	local := []Result{
		{Name: "fixture_read", Kind: kindMCPTool, Status: statusSkip},
		{Name: "start_pentest", Kind: kindMCPTool, Status: statusSkip},
	}
	for _, tt := range []struct {
		name, token string
		env         []string
		wantExit    int
		want        []Result
		wantError   string
	}{
		{name: "pass", token: hostedTestToken, want: append(local,
			Result{Name: "fixture_read", Kind: kindMCPTool, Status: statusPass, Target: targetHosted},
			Result{Name: "fixture_write", Kind: kindMCPTool, Status: statusSkip, Target: targetHosted},
			Result{Name: "fixture_read", Kind: kindMCPTool, Status: statusPass, Target: targetBridge},
			Result{Name: "fixture_write", Kind: kindMCPTool, Status: statusSkip, Target: targetBridge},
		)},
		{name: "token refused", token: "wrong-" + hostedTestToken, wantExit: 1, want: append(local,
			Result{Name: hosted.URL + "/mcp", Kind: kindMCPSurface, Status: statusFail, HTTPStatus: http.StatusUnauthorized, Target: targetHosted},
			Result{Name: "nullify mcp serve --remote", Kind: kindMCPSurface, Status: statusFail, HTTPStatus: http.StatusUnauthorized, Target: targetBridge},
		), wantError: "refused the token in NULLIFY_MCP_TOKEN"},
		{name: "relay refuses a host outside nullify.ai", token: hostedTestToken, env: []string{"COMPAT_RELAY_NULLIFY_HOSTS=1"}, wantExit: 1, want: append(local,
			Result{Name: "fixture_read", Kind: kindMCPTool, Status: statusPass, Target: targetHosted},
			Result{Name: "fixture_write", Kind: kindMCPTool, Status: statusSkip, Target: targetHosted},
			Result{Name: "nullify mcp serve --remote", Kind: kindMCPSurface, Status: statusFail, Target: targetBridge},
		)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "--bin", os.Args[0], "--surface", surface, "--tools", tools, "--parallel", "1", "--timeout", "2s", "--mcp-url", hosted.URL+"/mcp", "--mcp-bridge")
			cmd.Env = append(append(os.Environ(), "COMPAT_RUN_HARNESS=1", hostedTokenEnv+"="+tt.token), tt.env...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := cmd.Output()
			require.NotNil(t, cmd.ProcessState)
			require.Equal(t, tt.wantExit, cmd.ProcessState.ExitCode(), "%v %s", err, stderr.String())

			var report Report
			require.NoError(t, json.Unmarshal(output, &report))
			require.Len(t, report.Results, len(tt.want), string(output))
			for i, want := range tt.want {
				got := report.Results[i]
				require.Equal(t, []any{want.Name, want.Kind, want.Status, want.HTTPStatus, want.Target}, []any{got.Name, got.Kind, got.Status, got.HTTPStatus, got.Target})
			}
			if tt.wantError != "" {
				require.Contains(t, report.Results[len(report.Results)-1].Error, tt.wantError)
			}
			require.NotContains(t, string(output), hostedTestToken)
			require.NotContains(t, string(output), shapeToken)
			require.NotContains(t, stderr.String(), hostedTestToken)
		})
	}
	require.Zero(t, writes.Load())
}
