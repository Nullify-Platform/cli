//go:build !windows

package cmd

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/require"
)

// TestMCPServeOverStdio starts the CLI as an AI tool does and calls the tools for
// a coding agent against a fake API.
func TestMCPServeOverStdio(t *testing.T) {
	if os.Getenv("NULLIFY_TEST_MCP_SERVE") == "child" {
		rootCmd.SetArgs(os.Args[3:])
		if err := Execute(); err != nil {
			os.Exit(ExitCodeForError(err))
		}
		return
	}

	answers := map[string]string{
		"/context/repositories":                           `{"repositories":[{"id":"999","name":"acme/api"}]}`,
		"/admin/manager/settings":                         `{"settings":{"groundRules":"No raw SQL."}}`,
		"/admin/teams":                                    `{"teams":[],"nextToken":""}`,
		"/admin/code-ownership":                           `{"team":"Billing","owners":[],"reviewers":[]}`,
		"/admin/findings":                                 `{"total":1,"findings":[{"id":"f1","type":"SAST","title":"SQL injection","filePath":"app.go","startLine":3}]}`,
		"/context/memories/search":                        `{"count":0,"results":[]}`,
		"/pkgfirewall/exception-requests/explain@4.17.21": `{"ecosystem":"npm","name":"lodash","action":"block","rule":"cooldown","requestable":true}`,
		"/pkgfirewall/exception-requests/explain@4.17.20": `{"ecosystem":"npm","name":"lodash","action":"allow"}`,
		"/context/deps/active":                            `{"dependencies":[{"version":"4.17.20"}],"numItems":1}`,
		"/pkgfirewall/downloads":                          `{"downloads":[]}`,
		"/pkgfirewall/exception-requests":                 `{"request":{"id":"r1","state":"pending"}}`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if v := r.URL.Query().Get("version"); v != "" {
			key += "@" + v
		}
		body, ok := answers[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	home, repo := t.TempDir(), t.TempDir()
	ca := filepath.Join(home, "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	out, err := exec.Command("git", "-C", repo, "init").CombinedOutput()
	require.NoError(t, err, string(out))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n"), 0o600))
	t.Chdir(repo)

	env := []string{"NULLIFY_TEST_MCP_SERVE=child", "PATH=" + os.Getenv("PATH"), "HOME=" + home, "NULLIFY_TOKEN=fixture", "NULLIFY_GITHUB_OWNER_ID=123", "NULLIFY_CA_BUNDLE=" + ca, "NULLIFY_HOST=" + srv.URL}
	binary, err := os.Executable()
	require.NoError(t, err)
	c, err := client.NewStdioMCPClient(binary, env, "-test.run=^TestMCPServeOverStdio$", "--", "mcp", "serve", "--tools", "default-write", "--repo", "acme/api")
	require.NoError(t, err)
	defer c.Close()

	hello, err := c.Initialize(t.Context(), mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "test", Version: "1"},
	}})
	require.NoError(t, err)
	require.Contains(t, hello.Instructions, "Before you edit a file, call nullify_get_file_context")

	listed, err := c.ListTools(t.Context(), mcp.ListToolsRequest{})
	require.NoError(t, err)
	access := map[string]bool{}
	for _, tool := range listed.Tools {
		access[tool.Name] = *tool.Annotations.ReadOnlyHint
	}

	tests := []struct {
		tool     string
		args     map[string]any
		readOnly bool
		want     []string
	}{
		{tool: "nullify_get_file_context", args: map[string]any{"file_path": filepath.Join(repo, "app.go")}, readOnly: true, want: []string{`"file":"app.go"`, `"id":"f1"`, "No raw SQL.", `"team":"Billing"`, `"repositoryContext: `}},
		{tool: "nullify_check_package", args: map[string]any{"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}, readOnly: true, want: []string{`"verdict":"deny"`, `"allowedVersion":"4.17.20"`, "nullify_request_package_exception"}},
		{tool: "nullify_request_package_exception", args: map[string]any{"ecosystem": "npm", "name": "lodash", "version": "4.17.21", "reason": "Needed for a hotfix"}, want: []string{`"state":"pending"`}},
		{tool: "nullify_scan_diff_security", readOnly: true, want: []string{"insecure-tls", `"notScanned":[]`}},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			readOnly, ok := access[tt.tool]
			require.True(t, ok, "tools/list has the tool")
			require.Equal(t, tt.readOnly, readOnly)

			res, err := c.CallTool(t.Context(), mcp.CallToolRequest{Params: mcp.CallToolParams{Name: tt.tool, Arguments: tt.args}})
			require.NoError(t, err)
			require.False(t, res.IsError, res.Content)
			text, ok := res.Content[0].(mcp.TextContent)
			require.True(t, ok)
			for _, want := range tt.want {
				require.Contains(t, text.Text, want)
			}
		})
	}
}
