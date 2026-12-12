package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	cliclient "github.com/nullify-platform/cli/internal/client"
	climcp "github.com/nullify-platform/cli/internal/mcp"
)

func TestMCPWriteShape(t *testing.T) {
	tests := []struct {
		name                  string
		requests              []capturedRequest
		toolError             string
		wait                  bool
		wantStatus, wantError string
	}{
		{name: "match", requests: []capturedRequest{{"POST", "/things", []byte(`{"name":"fixture"}`)}}, wantStatus: statusPass},
		{name: "path", requests: []capturedRequest{{"POST", "/gone", nil}}, wantStatus: statusFail, wantError: "POST /gone: path not in the spec"},
		{name: "method", requests: []capturedRequest{{"PATCH", "/things", nil}}, wantStatus: statusFail, wantError: "PATCH /things: method not in the spec for this path"},
		{name: "body", requests: []capturedRequest{{"POST", "/things", []byte(`{"unknown":true}`)}}, wantStatus: statusFail, wantError: `POST /things: body field "unknown" not in the spec`},
		{name: "multiple", requests: []capturedRequest{{"GET", "/things", nil}, {"POST", "/gone", nil}}, wantStatus: statusFail, wantError: "POST /gone: path not in the spec"},
		{name: "read only", requests: []capturedRequest{{"GET", "/things", nil}}, wantStatus: statusFail, wantError: "no write request captured"},
		{name: "no request", wantStatus: statusFail, wantError: "no write request captured"},
		{name: "tool error", requests: []capturedRequest{{"POST", "/things", nil}}, toolError: "refused " + shapeToken, wantStatus: statusFail, wantError: "refused [redacted]"},
		{name: "timeout", wait: true, wantStatus: statusFail, wantError: "tool timed out or cancelled; no write request captured"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capture, err := newCaptureServer(t.TempDir())
			require.NoError(t, err)
			defer capture.Close()
			spec, err := loadSpec(writeTestSpec(t))
			require.NoError(t, err)
			_, host := capture.slot()
			s := server.NewMCPServer("fixture", "1")
			s.AddTool(mcpgo.NewTool("write"), func(ctx context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				if tt.wait {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				for _, r := range tt.requests {
					req, err := http.NewRequestWithContext(ctx, r.Method, host+r.Path, strings.NewReader(string(r.Body)))
					if err != nil {
						return nil, err
					}
					resp, err := capture.srv.Client().Do(req)
					if err != nil {
						return nil, err
					}
					resp.Body.Close()
				}
				if tt.toolError != "" {
					return mcpgo.NewToolResultError(tt.toolError), nil
				}
				return mcpgo.NewToolResultText("{}"), nil
			})
			c, err := client.NewInProcessClient(s)
			require.NoError(t, err)
			defer c.Close()
			require.NoError(t, c.Start(context.Background()))
			init := mcpgo.InitializeRequest{}
			init.Params.ProtocolVersion = mcpgo.LATEST_PROTOCOL_VERSION
			_, err = c.Initialize(context.Background(), init)
			require.NoError(t, err)
			shape := &shapeChecker{spec: spec, capture: capture}
			result := shape.checkTool(context.Background(), c, "write", toolCase{name: "fixture", args: map[string]any{}}, 100*time.Millisecond)
			require.Equal(t, tt.wantStatus, result.Status)
			require.Equal(t, tt.wantError, result.Error)
		})
	}
}

func TestMCPWriteFixtures(t *testing.T) {
	tests := []struct {
		name       string
		tool       mcpgo.Tool
		wantCount  int
		wantReason string
	}{
		{name: "unknown", tool: mcpgo.NewTool("new_write"), wantReason: "no write fixture for this tool"},
		{name: "new required field", tool: mcpgo.NewTool("start_pentest", mcpgo.WithString("new", mcpgo.Required())), wantReason: "no fixture for required argument: new"},
		{name: "type without enum", tool: mcpgo.NewTool("nullify_archive_finding", mcpgo.WithString("type", mcpgo.Required())), wantReason: "type has no supported enum fixture"},
		{name: "all types", tool: mcpgo.NewTool("nullify_archive_finding", mcpgo.WithString("type", mcpgo.Required(), mcpgo.Enum("sast", "sca")), mcpgo.WithString("id", mcpgo.Required())), wantCount: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cases, reason := writeToolCases(tt.tool)
			require.Equal(t, tt.wantReason, reason)
			require.Len(t, cases, tt.wantCount)
		})
	}
}

func TestAllMCPWriteToolsAgainstPinnedSpec(t *testing.T) {
	capture, err := newCaptureServer(t.TempDir())
	require.NoError(t, err)
	defer capture.Close()
	spec, err := loadSpec("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	text, err := os.ReadFile("../../spec/mcp-tools.tsv")
	require.NoError(t, err)
	snapshot, err := climcp.ParseToolSurface(string(text))
	require.NoError(t, err)
	_, host := capture.slot()
	apiClient := api.NewClient("unused.invalid", shapeToken, nil, api.WithHTTPClient(capture.srv.Client()))
	apiClient.BaseURL = host
	orgs := climcp.Orgs{Resolve: func(context.Context, string) (map[string]string, string, error) { return nil, "", nil }, List: func(context.Context) (any, error) { return []string{}, nil }}
	s := climcp.NewServer(apiClient, climcp.ToolSetAll, orgs, climcp.Defaults{})
	c, err := client.NewInProcessClient(s)
	require.NoError(t, err)
	defer c.Close()
	require.NoError(t, c.Start(context.Background()))
	results, err := checkMCPWrites(context.Background(), c, snapshot, &shapeChecker{spec: spec, capture: capture}, time.Second)
	require.NoError(t, err)
	covered := map[string]bool{}
	for _, result := range results {
		require.Equal(t, statusPass, result.Status, "%+v", result)
		covered[strings.Split(result.Name, "/")[0]] = true
	}
	for _, entry := range snapshot {
		if entry.Annotation == "destructive" {
			require.True(t, covered[entry.Name], entry.Name)
		}
	}
	t.Logf("%d tool/type cases across %d destructive tools", len(results), len(covered))
}

func TestMCPWriteBinaryIsolation(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer live.Close()
	t.Setenv("NULLIFY_HOST", live.URL)
	t.Setenv("NULLIFY_TOKEN", testToken)
	t.Setenv("COMPAT_PARENT_SECRET", testToken)
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".nullify"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(os.Getenv("HOME"), ".nullify", "config.json"), []byte(`{"host":"`+live.URL+`"}`), 0o600))
	home := t.TempDir()
	capture, err := newCaptureServer(home)
	require.NoError(t, err)
	defer capture.Close()
	spec, err := loadSpec(writeTestSpec(t))
	require.NoError(t, err)
	results, err := checkMCPWriteBinary(context.Background(), os.Args[0], []climcp.ToolEntry{{Name: "start_pentest", Annotation: "destructive"}}, &shapeChecker{spec: spec, capture: capture}, home, time.Second)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, statusPass, results[0].Status, "%+v", results)
	require.Zero(t, hits.Load())
	require.NotContains(t, fmt.Sprint(results), testToken)
}

func TestMCPWriteBinaryFromPATH(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "compat-fixture-cli.exe")
	data, err := os.ReadFile(os.Args[0])
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(binary, data, 0o700))
	t.Setenv("PATH", filepath.Dir(binary)+string(os.PathListSeparator)+os.Getenv("PATH"))
	home := t.TempDir()
	capture, err := newCaptureServer(home)
	require.NoError(t, err)
	defer capture.Close()
	spec, err := loadSpec(writeTestSpec(t))
	require.NoError(t, err)
	results, err := checkMCPWriteBinary(context.Background(), filepath.Base(binary), []climcp.ToolEntry{{Name: "start_pentest", Annotation: "destructive"}}, &shapeChecker{spec: spec, capture: capture}, home, time.Second)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, statusPass, results[0].Status, "%+v", results)
}

func fakeMCPWriteCLI() int {
	if os.Getenv("COMPAT_PARENT_SECRET") != "" || os.Getenv("NULLIFY_TOKEN") != shapeToken {
		return 3
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".nullify", "config.json")); !os.IsNotExist(err) {
		return 4
	}
	if ca := os.Getenv("NULLIFY_CA_BUNDLE"); ca != "" {
		if err := cliclient.TrustCABundle(ca); err != nil {
			return 6
		}
	}
	s := server.NewMCPServer("fixture", "1")
	s.AddTool(mcpgo.NewTool("start_pentest", mcpgo.WithString("application_id", mcpgo.Required())), func(ctx context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		c := api.NewClient(os.Getenv("NULLIFY_HOST"), os.Getenv("NULLIFY_TOKEN"), nil)
		c.BaseURL = os.Getenv("NULLIFY_HOST")
		_, err := c.GetRaw(ctx, "/things")
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/things", strings.NewReader(`{"name":"fixture"}`))
		if err != nil {
			return nil, err
		}
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		return mcpgo.NewToolResultText("{}"), nil
	})
	if err := server.ServeStdio(s); err != nil {
		return 5
	}
	return 0
}

func TestMCPWriteBuiltBinary(t *testing.T) {
	bin := os.Getenv("COMPAT_TEST_BIN")
	if bin == "" {
		t.Skip("set COMPAT_TEST_BIN to check a built CLI over stdio")
	}
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer live.Close()
	t.Setenv("NULLIFY_HOST", live.URL)
	t.Setenv("NULLIFY_TOKEN", testToken)
	home := t.TempDir()
	capture, err := newCaptureServer(home)
	require.NoError(t, err)
	defer capture.Close()
	spec, err := loadSpec("../../spec/nullify-openapi-bundle.yaml")
	require.NoError(t, err)
	text, err := os.ReadFile("../../spec/mcp-tools.tsv")
	require.NoError(t, err)
	snapshot, err := climcp.ParseToolSurface(string(text))
	require.NoError(t, err)
	results, err := checkMCPWriteBinary(context.Background(), bin, snapshot, &shapeChecker{spec: spec, capture: capture}, home, 5*time.Second)
	require.NoError(t, err)
	require.Len(t, results, 133)
	for _, result := range results {
		require.Equal(t, statusPass, result.Status, "%+v", result)
	}
	require.Zero(t, hits.Load())
	t.Logf("%d cases passed over stdio with no requests to the configured host", len(results))
}

func TestRunMCPWriteShapeReports(t *testing.T) {
	var liveHits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		liveHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer live.Close()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", live.URL)
	t.Setenv("NULLIFY_TOKEN", shapeToken)
	t.Setenv("COMPAT_PARENT_SECRET", "")
	dir := t.TempDir()
	surface := filepath.Join(dir, "surface.tsv")
	tools := filepath.Join(dir, "tools.tsv")
	incompatible := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(surface, []byte("nullify api\t\t\t\t\n"), 0o600))
	require.NoError(t, os.WriteFile(tools, []byte("start_pentest\tdestructive\tall\n"), 0o600))
	require.NoError(t, os.WriteFile(incompatible, []byte(strings.ReplaceAll(testSpec, "name: {type: string}", "other: {type: string}")), 0o600))
	tests := []struct {
		name, spec               string
		wantShapes, wantFailures int
	}{
		{name: "without spec"},
		{name: "matching spec", spec: writeTestSpec(t), wantShapes: 1},
		{name: "incompatible spec", spec: incompatible, wantShapes: 1, wantFailures: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report, err := run(context.Background(), config{bin: os.Args[0], surface: surface, tools: tools, spec: tt.spec, timeout: time.Second, parallel: 1, host: live.URL, token: shapeToken})
			require.NoError(t, err)
			shapes := 0
			for _, result := range report.Results {
				if result.Kind == kindMCPWriteShape {
					shapes++
				}
			}
			require.Equal(t, tt.wantShapes, shapes)
			require.Equal(t, tt.wantFailures, report.Totals[statusFail], "%+v", report.Results)
		})
	}
	require.Zero(t, liveHits.Load())
}
