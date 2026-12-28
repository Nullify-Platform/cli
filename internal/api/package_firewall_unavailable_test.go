package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageFirewallRoutesUnavailable(t *testing.T) {
	snapshot, err := os.ReadFile("../../spec/command-surface.tsv")
	require.NoError(t, err)
	var routes []string
	for _, line := range strings.Split(string(snapshot), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) == 5 && strings.HasPrefix(fields[0], "nullify api pkgfirewall ") {
			routes = append(routes, fields[2])
		}
	}
	require.Len(t, routes, 44)

	for _, tt := range routes {
		t.Run(tt, func(t *testing.T) {
			method, path, ok := strings.Cut(tt, " ")
			require.True(t, ok)
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, method, r.Method)
				assert.Equal(t, path, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, err := w.Write([]byte(`{"message":"Not Found"}`))
				assert.NoError(t, err)
			}))
			defer server.Close()

			c := NewClient("api.example.nullify.ai", "synthetic-test-token", nil,
				WithHTTPClient(&http.Client{Transport: client.NewRetryTransport(deliverTo(server))}))
			_, err := c.do(context.Background(), method, c.BaseURL+path, nil)
			require.EqualError(t, err, fmt.Sprintf("the Developer firewall package operation is unavailable on this server (API error 404 on %s)", path))
			var apiErr *apierror.APIError
			require.ErrorAs(t, err, &apiErr)
			require.True(t, apiErr.IsRouteMissing())
			require.Equal(t, method, apiErr.Method)
			require.Equal(t, 1, calls)
		})
	}
}

func TestPackageFirewallProxyPrefix(t *testing.T) {
	tests := []struct {
		name  string
		base  string
		route string
		want  string
	}{
		{"/admin/assessments/scan-coverage", "", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /admin/assessments/scan-coverage)"},
		{"/pkgfirewall/devices", "", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on /pkgfirewall/devices)"},
		{"/api/admin/assessments/scan-coverage", "/api", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /api/admin/assessments/scan-coverage)"},
		{"/api/pkgfirewall/devices", "/api", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on /api/pkgfirewall/devices)"},
		{"/pkgfirewall/api/admin/assessments/scan-coverage", "/pkgfirewall/api", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /pkgfirewall/api/admin/assessments/scan-coverage)"},
		{"/pkgfirewall/api/pkgfirewall/devices", "/pkgfirewall/api", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on /pkgfirewall/api/pkgfirewall/devices)"},
		{"/edge/api/pkgfirewall/api/admin/assessments/scan-coverage", "/edge/api/pkgfirewall/api", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /edge/api/pkgfirewall/api/admin/assessments/scan-coverage)"},
		{"/edge/api/pkgfirewall/api/pkgfirewall/devices", "/edge/api/pkgfirewall/api", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on /edge/api/pkgfirewall/api/pkgfirewall/devices)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, tt.base+tt.route, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, err := w.Write([]byte(`{"message":"Not Found"}`))
				assert.NoError(t, err)
			}))
			defer server.Close()
			c := NewClient("api.example.com"+tt.base, "synthetic-test-token", nil,
				WithHTTPClient(&http.Client{Transport: client.NewRetryTransport(deliverTo(server))}))
			_, err := c.do(context.Background(), http.MethodGet, c.BaseURL+tt.route, nil)
			require.EqualError(t, err, tt.want)
			var apiErr *apierror.APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
			require.Equal(t, tt.base+tt.route, apiErr.Path)
			require.Equal(t, http.MethodGet, apiErr.Method)
			require.True(t, apiErr.IsRouteMissing())
			require.Equal(t, 1, calls)
		})
	}
}
