package agentbackend

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	nullifymcp "github.com/nullify-platform/cli/internal/mcp"
)

func TestDefensiveBridgeRoutesEveryToolThroughTenantClient(t *testing.T) {
	const search = "POST /admin/findings"
	responses := map[string]string{
		search:                               `{"findings":[],"total":0,"hasMoreData":false}`,
		"GET /sast/findings/fixture-finding": `{"finding":{"id":"fixture-finding"}}`,
		"GET /sast/findings/fixture-finding/triage":         `{"version":"fixture-triage"}`,
		"GET /sast/findings/fixture-finding/autofix/status": `{"version":"fixture-status"}`,
		"GET /dast/pentest/scans/fixture-report/report":     `{"version":"fixture-report"}`,
	}
	var mu sync.Mutex
	counts := make(map[string]int)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route := r.Method + " " + r.URL.Path
		body, ok := responses[route]
		if !ok || r.URL.Query().Get("installationId") != "fixture-tenant" ||
			r.Header.Get("Authorization") != "Bearer fixture-api-token" {
			t.Errorf("unexpected fixture route or auth scope: %s", route)
			http.Error(w, "invalid fixture request", http.StatusForbidden)
			return
		}
		mu.Lock()
		counts[route]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(upstream.Close)
	client := api.NewClient(strings.TrimPrefix(upstream.URL, "https://"), "fixture-api-token",
		map[string]string{"installationId": "fixture-tenant"}, api.WithHTTPClient(upstream.Client()))
	client.BaseURL = upstream.URL
	handler := server.NewStreamableHTTPServer(nullifymcp.NewDefensiveServer(client, nullifymcp.Defaults{}), server.WithStateLess(true))
	bridge, err := StartBridge(t.Context(), handler)
	require.NoError(t, err)
	t.Cleanup(bridge.Close)

	finding := map[string]string{"type": "sast", "id": "fixture-finding"}
	for _, tt := range []struct {
		name      string
		arguments map[string]string
		want      string
	}{
		{"nullify_search_findings", map[string]string{"type": "sast"}, `"total":0`},
		{"nullify_get_finding", finding, "fixture-finding"},
		{"nullify_get_finding_triage", finding, "fixture-triage"},
		{"nullify_get_fix_status", finding, "fixture-status"},
		{"get_security_posture_summary", nil, `"complete": true`},
		{"get_pentest_report", map[string]string{"scan_id": "fixture-report"}, "fixture-report"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := callDefensiveBridge(t, bridge, tt.name, tt.arguments)
			require.False(t, reply.IsError, reply.Text)
			require.Contains(t, reply.Text, tt.want)
		})
	}

	for _, key := range []string{"org", "tenant", "tenantId", "installationId", "host", "url"} {
		reply := callDefensiveBridge(t, bridge, "nullify_get_finding", map[string]string{
			"type": "sast", "id": "fixture-finding", key: "other-fixture",
		})
		require.True(t, reply.IsError)
		require.Contains(t, reply.Text, "scope overrides are not allowed")
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, counts, len(responses))
	require.Greater(t, counts[search], 1, "search and posture both query the existing findings")
	delete(counts, search)
	for route, count := range counts {
		require.Equal(t, 1, count, route)
	}
}

type defensiveReply struct {
	IsError bool
	Text    string
}

func callDefensiveBridge(t *testing.T, bridge *Bridge, name string, arguments map[string]string) defensiveReply {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": arguments},
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bridge.URL, bytes.NewReader(payload))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+bridge.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var message struct {
		Result *struct {
			IsError bool
			Content []struct{ Text string }
		}
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&message))
	require.NotNil(t, message.Result, "tool response must include a result")
	require.Len(t, message.Result.Content, 1)
	return defensiveReply{IsError: message.Result.IsError, Text: message.Result.Content[0].Text}
}

func TestBridgeCapabilitiesAreIsolatedAndRevoked(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	first, err := StartBridge(t.Context(), handler)
	require.NoError(t, err)
	t.Cleanup(first.Close)
	second, err := StartBridge(t.Context(), handler)
	require.NoError(t, err)
	t.Cleanup(second.Close)
	require.NotEqual(t, first.Token, second.Token)

	client := &http.Client{Timeout: 2 * time.Second}
	call := func(bridge *Bridge, token string) (int, error) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, bridge.URL, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode, nil
	}
	status, err := call(second, first.Token)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, status)
	status, err = call(first, first.Token)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, status)
	first.Close()
	_, err = call(first, first.Token)
	require.Error(t, err)
	status, err = call(second, second.Token)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, status)
}
