package apierror

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRouteMissingUnavailableMessage(t *testing.T) {
	const unavailable = "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on %s)"
	tests := []struct {
		name   string
		route  string
		status int
		body   string
		want   string
	}{
		{"gateway missing route", "/admin/teams", 404, `{"message":"Not Found"}`, "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/teams)"},
		{"service router missing route", "/admin/observability/sources", 404, "404 page not found\n", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/observability/sources)"},
		{"missing route with query", "/admin/audit-logs?limit=5", 404, "404 page not found", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/audit-logs)"},
		{"cloud agents on an older server", "/manager/agent-sessions?limit=5", 404, `{"message":"Not Found"}`, "this Nullify server does not support cloud agents yet; it needs an update"},
		{"a cloud agent session that is gone", "/manager/agent-sessions/s1", 404, `{"code":"not_found","message":"No such session."}`, "API error 404 on /manager/agent-sessions/s1: No such session."},
		{"handler not found", "/manager/action-items/a1", 404, `{"error":"action item not found"}`, "API error 404 on /manager/action-items/a1: action item not found"},
		{"gateway message with extra fields", "/admin/install", 404, `{"message":"Not Found","code":"x"}`, "API error 404 on /admin/install: Not Found"},
		{"router body on 405", "/admin/install", 405, "404 page not found", "API error 405 on /admin/install: 404 page not found"},
		{"package firewall keeps its message", "/pkgfirewall/devices", 404, `{"message":"Not Found"}`, "the Developer firewall package operation is unavailable on this server (API error 404 on /pkgfirewall/devices)"},
		{"git firewall keeps its message", "/admin/git-firewall/policy", 404, `{"message":"Not Found"}`, "the Developer firewall Git operation is unavailable on this server (API error 404 on /admin/git-firewall/policy)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, _, _ := strings.Cut(tt.route, "?")
			resp := &http.Response{
				StatusCode: tt.status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}},
			}
			require.EqualError(t, HandleErrorForRoute(resp, tt.route), tt.want)
		})
	}

	t.Run("without a route", func(t *testing.T) {
		resp := &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(strings.NewReader(`{"message":"Not Found"}`)),
			Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/admin/integrations/cloud/azure/setup"}},
		}
		err := HandleError(resp)
		require.EqualError(t, err, strings.Replace(unavailable, "%s", "/admin/integrations/cloud/azure/setup", 1))
		var apiErr *APIError
		require.ErrorAs(t, err, &apiErr)
		require.True(t, apiErr.IsNotFound())
	})
}
