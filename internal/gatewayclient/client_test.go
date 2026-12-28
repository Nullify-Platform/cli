package gatewayclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateLoopbackURL(t *testing.T) {
	for _, good := range []string{
		"http://127.0.0.1:8080",
		"http://127.0.0.1:9000/prefix",
		"http://[::1]:8080",
	} {
		u, err := ValidateLoopbackURL(good)
		require.NoError(t, err, good)
		require.NotNil(t, u)
	}
	for _, bad := range []string{
		"",
		"https://127.0.0.1:8080",
		"http://localhost:8080",
		"http://0.0.0.0:8080",
		"http://10.0.0.1:8080",
		"http://example.com",
		"http://user:pass@127.0.0.1:8080",
	} {
		_, err := ValidateLoopbackURL(bad)
		require.ErrorIs(t, err, ErrNonLoopbackURL, bad)
	}
}

func TestUnixSocketTransportToolsAndMCP(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "nlgc-*")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gateway.sock")

	ln, err := net.Listen("unix", sock)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	require.NoError(t, os.Chmod(sock, 0o600))

	mux := http.NewServeMux()
	mux.HandleFunc(ToolsPath, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tools": []Tool{{Name: "list_findings", Description: "List security findings"}},
			})
		case http.MethodPost:
			var req struct {
				Name  string         `json:"name"`
				Input map[string]any `json:"input"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			require.Equal(t, "list_findings", req.Name)
			require.Equal(t, "high", req.Input["severity"])
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":     true,
				"result": map[string]any{"count": 3},
			})
		}
	})
	mux.HandleFunc(MCPPath, func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "sess-123")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req["id"],
			"result":  map[string]any{"protocolVersion": "2025-03-26", "tools": []string{"list_findings"}},
		})
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	t.Setenv(EnvSocket, sock)
	t.Setenv(EnvURL, "")
	require.True(t, Enabled())

	gc, err := NewFromEnv()
	require.NoError(t, err)

	tools, _, err := gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Len(t, tools, 1)
	require.Equal(t, "list_findings", tools[0].Name)

	res, _, err := gc.CallTool(context.Background(), "list_findings", json.RawMessage(`{"severity":"high"}`))
	require.NoError(t, err)
	require.True(t, res.OK)

	var out bytes.Buffer
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
	require.NoError(t, gc.ServeMCPStdio(context.Background(), in, &out, &bytes.Buffer{}))
	require.Contains(t, out.String(), `"protocolVersion":"2025-03-26"`)
}

func TestLoopbackURLTransport(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, ToolsPath, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tools":[{"name":"ping"}]}`))
	}))
	t.Cleanup(ts.Close)

	t.Setenv(EnvSocket, "")
	t.Setenv(EnvURL, ts.URL)

	gc, err := NewFromEnv()
	require.NoError(t, err)
	tools, _, err := gc.ListTools(context.Background())
	require.NoError(t, err)
	require.Len(t, tools, 1)
	require.Equal(t, "ping", tools[0].Name)
}

func TestMCPRelayConcurrentLogWritesRaceFree(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)

	gc, err := NewFromURL(ts.URL)
	require.NoError(t, err)

	var in strings.Builder
	for range 16 {
		// Notifications have no "id" so errors are logged concurrently to logOut.
		in.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	}
	var out, logOut bytes.Buffer
	require.NoError(t, gc.ServeMCPStdio(context.Background(), strings.NewReader(in.String()), &out, &logOut))
	require.Equal(t, 16, strings.Count(logOut.String(), "nullify mcp gateway:"))
}
