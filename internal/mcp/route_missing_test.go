package mcp

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

type missingRouteTransport struct {
	t    *testing.T
	path string
	body string
}

func (m missingRouteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	require.Equal(m.t, m.path, req.URL.Path)
	return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(m.body)), Request: req}, nil
}

func TestToolsReportMissingRouteAsUnavailable(t *testing.T) {
	tests := []struct {
		tool string
		path string
		body string
	}{
		{"nullify_list_telemetry_sources", "/admin/observability/sources", "404 page not found\n"},
		{"nullify_list_telemetry_sources", "/admin/observability/sources", `{"message":"Not Found"}`},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			c := api.NewClient("acme.nullify.ai", "synthetic-test-token", map[string]string{},
				api.WithHTTPClient(&http.Client{Transport: missingRouteTransport{t: t, path: tt.path, body: tt.body}}))
			s := newTestMCPServer(c, ToolSetAll, Defaults{})

			res := callFindingTool(t, s, tt.tool, nil)

			require.True(t, res.IsError)
			require.Equal(t,
				"Error: operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on "+tt.path+")",
				res.Content[0].(mcp.TextContent).Text)
		})
	}
}
