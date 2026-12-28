package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/gatewayclient"
)

func TestToolListAndCallViaGatewaySocketWithoutCredentials(t *testing.T) {
	// Point HOME to an empty directory so any accidental read of ~/.nullify/credentials.json would fail.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("NULLIFY_HOST", "")

	dir, err := os.MkdirTemp("/tmp", "nltool-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gateway.sock")

	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	require.NoError(t, os.Chmod(sock, 0o600))

	mux := http.NewServeMux()
	mux.HandleFunc(gatewayclient.MCPPath, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]string{"protocolVersion": "2025-03-26"}
		case "tools/list":
			result = map[string]any{"tools": []gatewayclient.Tool{{Name: "list_findings"}}}
		case "tools/call":
			require.Equal(t, "list_findings", req.Params.Name)
			require.Equal(t, "critical", req.Params.Arguments["severity"])
			result = map[string]any{"content": []map[string]string{{"type": "text", "text": "f-1"}}}
		default:
			http.Error(w, "bad method", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	t.Setenv(gatewayclient.EnvSocket, sock)
	t.Setenv(gatewayclient.EnvURL, "")

	var listOut bytes.Buffer
	listCmd := newToolCmd()
	listCmd.SetOut(&listOut)
	listCmd.SetArgs([]string{"list", "--json"})
	require.NoError(t, listCmd.ExecuteContext(context.Background()))
	require.Contains(t, listOut.String(), `"list_findings"`)

	var callOut bytes.Buffer
	callCmd := newToolCmd()
	callCmd.SetOut(&callOut)
	callCmd.SetArgs([]string{"call", "list_findings", "--input", `{"severity":"critical"}`, "--json"})
	require.NoError(t, callCmd.ExecuteContext(context.Background()))
	require.Contains(t, callOut.String(), `"f-1"`)
}

func TestGatewayRequiresExplicitScope(t *testing.T) {
	t.Setenv(gatewayclient.EnvSocket, "")
	t.Setenv(gatewayclient.EnvURL, "")
	t.Setenv("HOME", t.TempDir())
	require.ErrorIs(t, serveGatewayMCP(t.Context()), gatewayclient.ErrNotConfigured)
	cmd := newToolCmd()
	cmd.SetArgs([]string{"list"})
	require.ErrorContains(t, cmd.ExecuteContext(t.Context()), "--session")
	t.Setenv(gatewayclient.EnvSocket, "unused")
	cmd = newToolCmd()
	cmd.SetArgs([]string{"list", "--session", "other"})
	require.ErrorContains(t, cmd.ExecuteContext(t.Context()), "cannot override")
}
