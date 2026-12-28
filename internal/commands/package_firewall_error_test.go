package commands

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPackageFirewallProxyPrefixErrors(t *testing.T) {
	tests := []struct {
		name    string
		base    string
		service string
		command string
		route   string
		want    string
	}{
		{"/admin", "", "admin", "list-scan-coverage", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on %s)"},
		{"/pkgfirewall", "", "pkgfirewall", "list-devices", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on %s)"},
		{"/api/admin", "/api", "admin", "list-scan-coverage", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on %s)"},
		{"/api/pkgfirewall", "/api", "pkgfirewall", "list-devices", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on %s)"},
		{"/pkgfirewall/api/admin", "/pkgfirewall/api", "admin", "list-scan-coverage", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on %s)"},
		{"/pkgfirewall/api/pkgfirewall", "/pkgfirewall/api", "pkgfirewall", "list-devices", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on %s)"},
		{"/edge/api/pkgfirewall/api/admin", "/edge/api/pkgfirewall/api", "admin", "list-scan-coverage", "/admin/assessments/scan-coverage", "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on %s)"},
		{"/edge/api/pkgfirewall/api/pkgfirewall", "/edge/api/pkgfirewall/api", "pkgfirewall", "list-devices", "/pkgfirewall/devices", "the Developer firewall package operation is unavailable on this server (API error 404 on %s)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, tt.base+tt.route, r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, err := w.Write([]byte(`{"message":"Not Found"}`))
				assert.NoError(t, err)
			}))
			defer server.Close()
			c := &api.Client{BaseURL: server.URL + tt.base, HTTPClient: &http.Client{Transport: client.NewRetryTransport(http.DefaultTransport)}}
			factory := func(context.Context) (*api.Client, error) { return c, nil }
			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			RegisterAdminCommands(root, factory)
			RegisterPkgfirewallCommands(root, factory)
			args := []string{tt.service, tt.command}
			if tt.service == "admin" {
				args = append(args, "--type=sast")
			}
			root.SetArgs(args)
			err := root.ExecuteContext(t.Context())
			require.EqualError(t, err, fmt.Sprintf(tt.want, tt.base+tt.route))
			var apiErr *apierror.APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
			require.Equal(t, tt.base+tt.route, apiErr.Path)
			require.Equal(t, 1, calls)
		})
	}
}
