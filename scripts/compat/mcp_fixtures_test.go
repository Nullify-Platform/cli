package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	climcp "github.com/nullify-platform/cli/internal/mcp"
	"github.com/stretchr/testify/require"
)

func TestLoadMCPReadFixtures(t *testing.T) {
	for _, tt := range []struct{ name, text, wantError string }{
		{"valid", `{"read":{"id":"private-id"}}`, ""},
		{"malformed", `{`, "invalid MCP read fixtures JSON"},
		{"trailing", `{} {}`, "invalid MCP read fixtures JSON"},
		{"oversize", `{}` + strings.Repeat(" ", 1<<20), "invalid MCP read fixtures JSON"},
		{"null", `null`, "invalid MCP read fixtures JSON"},
		{"array", `[]`, "invalid MCP read fixtures JSON"},
		{"nonobject arguments", `{"read":[]}`, "invalid MCP read fixtures JSON"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixtures.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.text), 0600))
			got, err := loadMCPReadFixtures(path)
			message := ""
			if err != nil {
				message = err.Error()
			}
			require.Equal(t, tt.wantError, message)
			if tt.wantError == "" {
				require.Equal(t, mcpReadFixtures{"read": {"id": "private-id"}}, got)
			}
		})
	}
	got, err := loadMCPReadFixtures("")
	require.NoError(t, err)
	require.Nil(t, got)
	_, err = loadMCPReadFixtures(filepath.Join(t.TempDir(), "absent"))
	require.EqualError(t, err, "cannot open MCP read fixtures")
}

func fixtureReadTool() mcpgo.Tool {
	return mcpgo.NewTool("read", mcpgo.WithReadOnlyHintAnnotation(true), mcpgo.WithDestructiveHintAnnotation(false), mcpgo.WithString("id", mcpgo.Required(), mcpgo.Enum("private-id")), mcpgo.WithNumber("limit"), mcpgo.WithBoolean("active"), mcpgo.WithArray("tags", mcpgo.Items(map[string]any{"type": "string"})), mcpgo.WithObject("filter", mcpgo.Properties(map[string]any{"value": map[string]any{"type": "string"}}), mcpgo.AdditionalProperties(false)))
}

func TestMCPFixtureRefusalsBeforeCalls(t *testing.T) {
	const readOnlyError = "MCP read fixtures must name tools marked read-only in both snapshot and server"
	const schemaError = "MCP fixture arguments do not match the tool input schema"
	for _, tt := range []struct {
		name                           string
		tool                           mcpgo.Tool
		annotation, fixture, wantError string
	}{
		{"valid", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","limit":2,"active":true,"tags":["x"],"filter":{"value":"x"}}}`, ""},
		{"unknown tool", fixtureReadTool(), "read-only", `{"unknown":{}}`, readOnlyError},
		{"missing snapshot", fixtureReadTool(), "", `{"read":{"id":"private-id"}}`, readOnlyError},
		{"destructive snapshot", fixtureReadTool(), "destructive", `{"read":{"id":"private-id"}}`, readOnlyError},
		{"missing server annotation", mcpgo.NewTool("read"), "read-only", `{"read":{}}`, readOnlyError},
		{"false server annotation", mcpgo.NewTool("read", mcpgo.WithReadOnlyHintAnnotation(false)), "read-only", `{"read":{}}`, readOnlyError},
		{"conflicting server annotation", mcpgo.NewTool("read", mcpgo.WithReadOnlyHintAnnotation(true), mcpgo.WithDestructiveHintAnnotation(true)), "read-only", `{"read":{}}`, readOnlyError},
		{"missing served tool", mcpgo.NewTool("different", mcpgo.WithReadOnlyHintAnnotation(true)), "read-only", `{"read":{}}`, readOnlyError},
		{"null arguments", fixtureReadTool(), "read-only", `{"read":null}`, "MCP fixture arguments must be an object"},
		{"unknown property", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","unknown":true}}`, "unknown MCP fixture argument"},
		{"missing required", fixtureReadTool(), "read-only", `{"read":{}}`, schemaError},
		{"wrong string", fixtureReadTool(), "read-only", `{"read":{"id":2}}`, schemaError},
		{"wrong enum", fixtureReadTool(), "read-only", `{"read":{"id":"other"}}`, schemaError},
		{"wrong number", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","limit":"2"}}`, schemaError},
		{"wrong boolean", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","active":1}}`, schemaError},
		{"wrong array", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","tags":"x"}}`, schemaError},
		{"wrong array item", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","tags":[1]}}`, schemaError},
		{"wrong object", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","filter":[]}}`, schemaError},
		{"wrong nested value", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","filter":{"value":1}}}`, schemaError},
		{"unknown nested property", fixtureReadTool(), "read-only", `{"read":{"id":"private-id","filter":{"unknown":1}}}`, schemaError},
		{"external reference", mcpgo.NewTool("read", mcpgo.WithReadOnlyHintAnnotation(true), mcpgo.WithDestructiveHintAnnotation(false), mcpgo.WithString("id", func(s map[string]any) { s["$ref"] = "https://unused.invalid/schema" })), "read-only", `{"read":{"id":"private-id"}}`, "invalid MCP fixture input schema"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var fixtures mcpReadFixtures
			require.NoError(t, json.Unmarshal([]byte(tt.fixture), &fixtures))
			s := server.NewMCPServer("fixture", "1")
			var calls int
			s.AddTool(tt.tool, func(_ context.Context, r mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				calls++
				require.Equal(t, fixtures["read"], r.GetArguments())
				return mcpgo.NewToolResultText("private response"), nil
			})
			c, err := client.NewInProcessClient(s)
			require.NoError(t, err)
			defer c.Close()
			require.NoError(t, c.Start(t.Context()))
			results, err := checkMCP(t.Context(), c, []climcp.ToolEntry{{Name: "read", Annotation: tt.annotation}}, testToken, time.Second, fixtures)
			message := ""
			if err != nil {
				message = err.Error()
			}
			require.Equal(t, tt.wantError, message)
			wantCalls := 0
			if tt.wantError == "" {
				wantCalls = 1
				require.Equal(t, statusPass, results[0].Status)
			}
			require.Equal(t, wantCalls, calls)
		})
	}
}

func TestMCPFixtureExecution(t *testing.T) {
	for _, tt := range []struct {
		name, mode, wantStatus, wantError string
		fixture                           bool
		wantCalls                         int
	}{
		{"missing fixture", "", statusSkip, "needs arguments: id", false, 0},
		{"success", "", statusPass, "", true, 1},
		{"tool failure", "tool", statusFail, "fixture read tool failed", true, 1},
		{"transport failure", "transport", statusFail, "fixture read tool failed", true, 1},
		{"timeout", "timeout", statusFail, "fixture read tool failed", true, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			s := server.NewMCPServer("fixture", "1")
			s.AddTool(fixtureReadTool(), func(ctx context.Context, r mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				calls.Add(1)
				switch tt.mode {
				case "tool":
					return mcpgo.NewToolResultError(testToken + " private-id"), nil
				case "transport":
					return nil, errors.New(testToken + " private-id")
				case "timeout":
					<-ctx.Done()
					return nil, ctx.Err()
				}
				require.Equal(t, map[string]any{"id": "private-id"}, r.GetArguments())
				return mcpgo.NewToolResultText(testToken + " private-id"), nil
			})
			c, err := client.NewInProcessClient(s)
			require.NoError(t, err)
			defer c.Close()
			require.NoError(t, c.Start(t.Context()))
			var fixtures mcpReadFixtures
			if tt.fixture {
				fixtures = mcpReadFixtures{"read": {"id": "private-id"}}
			}
			results, err := checkMCP(t.Context(), c, []climcp.ToolEntry{{Name: "read", Annotation: "read-only"}}, testToken, 50*time.Millisecond, fixtures)
			require.NoError(t, err)
			require.Len(t, results, 1)
			require.Equal(t, tt.wantStatus, results[0].Status)
			require.Equal(t, tt.wantError, results[0].Error)
			require.EqualValues(t, tt.wantCalls, calls.Load())
			report := newReport("fake", results)
			require.Equal(t, 1, report.Totals[tt.wantStatus])
			data, err := json.Marshal(report)
			require.NoError(t, err)
			require.NotContains(t, string(data), testToken)
			require.NotContains(t, string(data), "private-id")
		})
	}
}

func TestMCPReadFixtureBuiltCLI(t *testing.T) {
	bin := os.Getenv("COMPAT_TEST_BIN")
	if bin == "" {
		t.Skip("COMPAT_TEST_BIN is not set")
	}
	home := t.TempDir()
	capture, err := newCaptureServer(home)
	require.NoError(t, err)
	defer capture.Close()
	id, host := capture.slot()
	var calls atomic.Int32
	capture.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, "GET", r.Method)
		require.Equal(t, "/"+id+"/api/context/sboms/repository/repo-1/project/project-1", r.URL.Path)
		require.Equal(t, "1", r.URL.Query().Get("pageSize"))
		require.Equal(t, "true", r.URL.Query().Get("preferUrl"))
		require.Equal(t, "Bearer "+testToken, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sboms":[]}`))
	})
	c, err := client.NewStdioMCPClientWithOptions(bin, nil, []string{"mcp", "serve", "--tools", string(climcp.ToolSetAll)}, transport.WithCommandFunc(func(ctx context.Context, command string, _ []string, args []string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, command, args...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "NULLIFY_HOST=" + host, "NULLIFY_TOKEN=" + testToken, "NULLIFY_CA_BUNDLE=" + capture.caFile, "NULLIFY_DISABLE_AUTOUPDATE=1"}
		return cmd, nil
	}))
	require.NoError(t, err)
	defer c.Close()
	init := mcpgo.InitializeRequest{}
	init.Params.ProtocolVersion = mcpgo.LATEST_PROTOCOL_VERSION
	_, err = c.Initialize(t.Context(), init)
	require.NoError(t, err)
	tools, err := listTools(t.Context(), c)
	require.NoError(t, err)
	served := map[string]mcpgo.Tool{}
	for _, tool := range tools {
		served[tool.Name] = tool
	}
	fixtures := mcpReadFixtures{"get_sbom": {"repository_id": "repo-1", "project_id": "project-1"}}
	require.NoError(t, validateMCPReadFixtures(fixtures, []climcp.ToolEntry{{Name: "get_sbom", Annotation: "read-only"}}, served))
	result := callTool(t.Context(), c, "get_sbom", testToken, 5*time.Second, fixtures["get_sbom"])
	require.Equal(t, statusPass, result.Status)
	require.EqualValues(t, 1, calls.Load())
}

func TestRunMCPFixtureReport(t *testing.T) {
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
	for _, tt := range []struct {
		name, fixture, wantKind, wantStatus string
		wantExit                            int
	}{
		{"no fixture", "", kindMCPTool, statusSkip, 0},
		{"tool failure", `{"fixture_read":{"id":"private-id"}}`, kindMCPTool, statusFail, 1},
		{"refused fixture", `{"start_pentest":{"application_id":"private-id"}}`, kindMCPSurface, statusFail, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"--bin", os.Args[0], "--surface", surface, "--tools", tools, "--parallel", "1", "--timeout", "2s"}
			if tt.fixture != "" {
				path := filepath.Join(t.TempDir(), "fixtures.json")
				require.NoError(t, os.WriteFile(path, []byte(tt.fixture), 0600))
				args = append(args, "--mcp-fixtures", path)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = append(os.Environ(), "COMPAT_RUN_HARNESS=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := cmd.Output()
			require.NotNil(t, cmd.ProcessState)
			require.Equal(t, tt.wantExit, cmd.ProcessState.ExitCode(), "%v %s", err, stderr.String())
			var report Report
			require.NoError(t, json.Unmarshal(output, &report))
			require.Equal(t, tt.wantExit, report.Totals[statusFail])
			require.Equal(t, tt.wantKind, report.Results[0].Kind)
			require.Equal(t, tt.wantStatus, report.Results[0].Status)
			require.NotContains(t, string(output), "private-id")
			require.NotContains(t, string(output), shapeToken)
			require.NotContains(t, string(output), "private response")
		})
	}
}
