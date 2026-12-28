package apierror

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPackageFirewallUnavailableMessage(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		status int
		body   string
		want   string
	}{
		{"missing route", "/pkgfirewall/devices", 404, `{"message":"Not Found"}`, "the Developer firewall package operation is unavailable on this server (API error 404 on /pkgfirewall/devices)"},
		{"proxy prefix", "/proxy/api/pkgfirewall/devices", 404, `{"message":"Not Found"}`, "the Developer firewall package operation is unavailable on this server (API error 404 on /proxy/api/pkgfirewall/devices)"},
		{"missing resource", "/pkgfirewall/devices/id", 404, `{"error":"device not found"}`, "API error 404 on /pkgfirewall/devices/id: device not found"},
		{"disabled service", "/pkgfirewall/devices", 404, `{"error":"pkgfirewall: package firewall is not enabled for this tenant"}`, "API error 404 on /pkgfirewall/devices: pkgfirewall: package firewall is not enabled for this tenant"},
		{"unauthorized", "/pkgfirewall/devices", 401, `{"message":"Not Found"}`, `API error 401 on /pkgfirewall/devices: {"message":"Not Found"}`},
		{"forbidden", "/pkgfirewall/devices", 403, `{"message":"Forbidden"}`, `API error 403 on /pkgfirewall/devices: {"message":"Forbidden"}`},
		{"rate limit", "/pkgfirewall/devices", 429, `{"error":"slow down"}`, "API error 429 on /pkgfirewall/devices: slow down"},
		{"server failure", "/pkgfirewall/devices", 500, `{"message":"Not Found"}`, `API error 500 on /pkgfirewall/devices: {"message":"Not Found"}`},
		{"malformed response", "/pkgfirewall/devices", 404, `not json`, "API error 404 on /pkgfirewall/devices: not json"},
		{"extra field", "/pkgfirewall/devices", 404, `{"message":"Not Found","detail":"other"}`, `API error 404 on /pkgfirewall/devices: {"message":"Not Found","detail":"other"}`},
		{"other service", "/context/devices", 404, `{"message":"Not Found"}`, "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /context/devices)"},
		{"service name in id", "/context/pkgfirewall/devices", 404, `{"message":"Not Found"}`, "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /context/pkgfirewall/devices)"},
		{"similar service name", "/pkgfirewall-other/devices", 404, `{"message":"Not Found"}`, "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on /pkgfirewall-other/devices)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := &http.Response{
				StatusCode: tt.status,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(tt.body)),
				Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Path: tt.path}},
			}
			err := HandleErrorForRoute(resp, strings.TrimPrefix(tt.path, "/proxy/api"))
			require.EqualError(t, err, tt.want)
			var apiErr *APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, tt.status, apiErr.StatusCode)
			require.Equal(t, tt.path, apiErr.Path)
		})
	}
}
