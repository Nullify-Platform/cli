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
	mux.HandleFunc(MCPPath, func(w http.ResponseWriter, r *http.Request) {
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
			result = map[string]any{"tools": []Tool{{Name: "list_findings"}}}
		case "tools/call":
			require.Equal(t, "list_findings", req.Params.Name)
			require.Equal(t, "high", req.Params.Arguments["severity"])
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
		require.Equal(t, MCPPath, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"ping"}]}}`))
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

func TestSignedInSessionTools(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "session-1", r.Header.Get(SessionHeader))
		require.Equal(t, "GitHub-42", r.URL.Query().Get("tenantId"))
		require.Equal(t, "42", r.URL.Query().Get("githubOwnerId"))
		if r.Method == http.MethodGet {
			require.Equal(t, ToolsPath, r.URL.Path)
			_, _ = w.Write([]byte(`{"tools":[{"name":"example"}]}`))
			return
		}
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, ToolsPath+"/example", r.URL.Path)
		var body map[string]map[string]string
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		require.Equal(t, map[string]map[string]string{"arguments": {"severity": "high"}}, body)
		_, _ = w.Write([]byte(`{"status":"success","toolName":"example","output":"done"}`))
	}))
	defer ts.Close()
	c := NewSessionClient(ts.URL, ts.Client(), "GitHub-42", "session-1", map[string]string{"githubOwnerId": "42"})
	tools, _, err := c.ListTools(t.Context())
	require.NoError(t, err)
	require.Len(t, tools, 1)
	result, _, err := c.CallTool(t.Context(), "example", json.RawMessage(`{"severity":"high"}`))
	require.NoError(t, err)
	require.Equal(t, "done", result.Output)
	for _, name := range []string{"..", "../example", "%2F", "a/b", "a?b"} {
		_, _, err = c.CallTool(t.Context(), name, nil)
		require.Error(t, err)
	}
}
