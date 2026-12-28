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
	mux.HandleFunc(gatewayclient.ToolsPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tools": []gatewayclient.Tool{{Name: "list_findings", Description: "List open findings"}},
			})
		case http.MethodPost:
			var req struct {
				Name  string         `json:"name"`
				Input map[string]any `json:"input"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			require.Equal(t, "list_findings", req.Name)
			require.Equal(t, "critical", req.Input["severity"])
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"items": []string{"f-1"}},
			})
		}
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
