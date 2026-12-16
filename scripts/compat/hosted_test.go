package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
)

const hostedTestToken = "compat-hosted-test-token-9876543210"

func TestParseHostedURL(t *testing.T) {
	tests := []struct {
		raw string
		ok  bool
	}{
		{"https://mcp.example.com/mcp", true},
		{"http://127.0.0.1:8080/mcp", true},
		{"http://localhost:8080/mcp", true},
		{"http://[::1]:8080/mcp", true},
		{"http://mcp.example.com/mcp", false},
		{"ftp://mcp.example.com/mcp", false},
		{"https:///mcp", false},
		{"/mcp", false},
		{"https://user:secret@mcp.example.com/mcp", false},
		{"https://mcp.example.com/mcp?token=x", false},
		{"https://mcp.example.com/mcp?", false},
		{"https://mcp.example.com/mcp#frag", false},
		{"https://mcp.example.com/%zz", false},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			_, err := parseHostedURL(tt.raw)
			if (err == nil) != tt.ok {
				t.Fatalf("parseHostedURL(%q) error = %v, want ok %v", tt.raw, err, tt.ok)
			}
		})
	}
}

func TestRunRefusesBadHostedConfigBeforeRequests(t *testing.T) {
	var requests atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer fake.Close()

	tests := []struct {
		name, url, token string
	}{
		{"no token", fake.URL + "/mcp", ""},
		{"non-loopback http", "http://mcp.example.com/mcp", hostedTestToken},
		{"query", fake.URL + "/mcp?a=b", hostedTestToken},
		{"user info", strings.Replace(fake.URL, "http://", "http://u:p@", 1) + "/mcp", hostedTestToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config{host: "acme.nullify.ai", token: testToken, parallel: 1, mcpURL: tt.url, mcpToken: tt.token, bin: "/nonexistent/cli"}
			_, err := run(t.Context(), cfg)
			if err == nil {
				t.Fatal("run() accepted the config")
			}
			if strings.Contains(err.Error(), hostedTestToken) {
				t.Errorf("error holds the token: %v", err)
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("server got %d requests, want 0", n)
	}
}

// hostedServer serves s over Streamable HTTP behind a bearer token check, and
// counts requests that have the wrong token.
func hostedServer(t *testing.T, s *server.MCPServer, badAuth *atomic.Int32) *httptest.Server {
	t.Helper()
	mcpHandler := server.NewStreamableHTTPServer(s)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+hostedTestToken {
			badAuth.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mcpHandler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := parseHostedURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCheckHostedMCP(t *testing.T) {
	s := server.NewMCPServer("fake", "1", server.WithToolCapabilities(true))
	readOnly := mcpgo.WithReadOnlyHintAnnotation(true)
	var readCalls, writeCalls atomic.Int32
	s.AddTool(mcpgo.NewTool("list_ok", readOnly), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		readCalls.Add(1)
		return mcpgo.NewToolResultText("[]"), nil
	})
	s.AddTool(mcpgo.NewTool("get_one", readOnly, mcpgo.WithDestructiveHintAnnotation(false), mcpgo.WithString("id", mcpgo.Required())), func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		readCalls.Add(1)
		if req.GetArguments()["id"] != "fixture-id" {
			t.Errorf("get_one arguments = %v", req.GetArguments())
		}
		return mcpgo.NewToolResultText("{}"), nil
	})
	s.AddTool(mcpgo.NewTool("delete_one", mcpgo.WithDestructiveHintAnnotation(true)), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		writeCalls.Add(1)
		return mcpgo.NewToolResultText("{}"), nil
	})

	var badAuth atomic.Int32
	ts := hostedServer(t, s, &badAuth)
	snapshot := []climcp.ToolEntry{
		{Name: "list_ok", Annotation: "read-only"},
		{Name: "get_one", Annotation: "read-only"},
		{Name: "delete_one", Annotation: "destructive"},
		{Name: "list_not_hosted", Annotation: "read-only"},
	}
	fixtures := mcpReadFixtures{"get_one": {"id": "fixture-id"}}

	results := checkHostedMCP(t.Context(), mustURL(t, ts.URL+"/mcp"), snapshot, hostedTestToken, 5*time.Second, nil, fixtures)

	want := map[string]string{
		"list_ok":         statusPass,
		"get_one":         statusPass,
		"delete_one":      statusSkip,
		"list_not_hosted": statusFail,
	}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(results), len(want), results)
	}
	for _, r := range results {
		if r.Status != want[r.Name] || r.Target != targetHosted {
			t.Errorf("result %+v, want status %q and target %q", r, want[r.Name], targetHosted)
		}
	}
	if n := badAuth.Load(); n != 0 {
		t.Errorf("%d requests without the bearer token", n)
	}
	if n := readCalls.Load(); n != 2 {
		t.Errorf("read tools called %d times, want 2", n)
	}
	if n := writeCalls.Load(); n != 0 {
		t.Errorf("destructive tool called %d times", n)
	}
}

func TestCheckHostedMCPFailures(t *testing.T) {
	released := make(chan struct{})
	var redirected atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		if r.Header.Get("Authorization") != "" {
			t.Error("the token was sent to the redirect target")
		}
	}))
	defer other.Close()

	tests := []struct {
		name       string
		handler    http.HandlerFunc
		httpStatus int
		errPart    string
	}{
		{
			name: "unauthorized",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource"`)
				w.WriteHeader(http.StatusUnauthorized)
			},
			httpStatus: http.StatusUnauthorized,
			errPart:    "refused the token",
		},
		{
			name: "forbidden",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("denied for " + hostedTestToken))
			},
			httpStatus: http.StatusForbidden,
			errPart:    "denied access",
		},
		{
			name: "redirect to another host",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+"/mcp", http.StatusTemporaryRedirect)
			},
			httpStatus: http.StatusTemporaryRedirect,
			errPart:    "not followed",
		},
		{
			name: "server error echoing the token",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("failed for " + hostedTestToken))
			},
			httpStatus: http.StatusInternalServerError,
		},
		{
			name: "timeout",
			handler: func(http.ResponseWriter, *http.Request) {
				<-released
			},
		},
	}
	parent := t
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(tt.handler)
			parent.Cleanup(ts.Close)

			results := checkHostedMCP(t.Context(), mustURL(t, ts.URL+"/mcp"), []climcp.ToolEntry{{Name: "list_ok", Annotation: "read-only"}}, hostedTestToken, 300*time.Millisecond, nil, nil)

			if len(results) != 1 {
				t.Fatalf("got %d results, want 1: %+v", len(results), results)
			}
			r := results[0]
			if r.Status != statusFail || r.Kind != kindMCPSurface || r.Target != targetHosted || r.HTTPStatus != tt.httpStatus {
				t.Errorf("result %+v", r)
			}
			if !strings.Contains(r.Error, tt.errPart) {
				t.Errorf("error %q does not contain %q", r.Error, tt.errPart)
			}
			report, err := json.Marshal(newReport("cli", results))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(report), hostedTestToken) {
				t.Errorf("report holds the token: %s", report)
			}
		})
	}
	t.Cleanup(func() { close(released) })
	if n := redirected.Load(); n != 0 {
		t.Errorf("redirect target got %d requests, want 0", n)
	}
}

func TestRunHostedReport(t *testing.T) {
	s := server.NewMCPServer("fake", "1", server.WithToolCapabilities(true))
	s.AddTool(mcpgo.NewTool("fixture_read", mcpgo.WithReadOnlyHintAnnotation(true)), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText("[]"), nil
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

	for _, tt := range []struct {
		name, token string
		wantExit    int
		want        []Result
	}{
		{"pass", hostedTestToken, 0, []Result{
			{Name: "fixture_read", Kind: kindMCPTool, Status: statusSkip},
			{Name: "start_pentest", Kind: kindMCPTool, Status: statusSkip},
			{Name: "fixture_read", Kind: kindMCPTool, Status: statusPass, Target: targetHosted},
		}},
		{"token refused", "wrong-" + hostedTestToken, 1, []Result{
			{Name: "fixture_read", Kind: kindMCPTool, Status: statusSkip},
			{Name: "start_pentest", Kind: kindMCPTool, Status: statusSkip},
			{Name: hosted.URL + "/mcp", Kind: kindMCPSurface, Status: statusFail, HTTPStatus: http.StatusUnauthorized, Target: targetHosted},
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "--bin", os.Args[0], "--surface", surface, "--tools", tools, "--parallel", "1", "--timeout", "2s", "--mcp-url", hosted.URL+"/mcp")
			cmd.Env = append(os.Environ(), "COMPAT_RUN_HARNESS=1", hostedTokenEnv+"="+tt.token)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			output, err := cmd.Output()
			require.NotNil(t, cmd.ProcessState)
			require.Equal(t, tt.wantExit, cmd.ProcessState.ExitCode(), "%v %s", err, stderr.String())

			var report Report
			require.NoError(t, json.Unmarshal(output, &report))
			require.Len(t, report.Results, len(tt.want))
			for i, want := range tt.want {
				got := report.Results[i]
				require.Equal(t, []any{want.Name, want.Kind, want.Status, want.HTTPStatus, want.Target}, []any{got.Name, got.Kind, got.Status, got.HTTPStatus, got.Target})
			}
			require.NotContains(t, string(output), hostedTestToken)
			require.NotContains(t, string(output), shapeToken)
			require.NotContains(t, stderr.String(), hostedTestToken)
		})
	}
}
