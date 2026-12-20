package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/stretchr/testify/require"
)

func TestRoutesMissingOnServerAreUnavailable(t *testing.T) {
	for _, path := range []string{"/admin/audit-logs", "/admin/install", "/admin/integrations/cloud/azure/setup", "/manager/sandboxes"} {
		t.Run(path, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.Equal(t, path, r.URL.Path)
				http.NotFound(w, r)
			}))
			defer server.Close()

			c := NewClient("api.example.nullify.ai", "synthetic-test-token", nil,
				WithHTTPClient(&http.Client{Transport: client.NewRetryTransport(deliverTo(server))}))
			_, err := c.do(context.Background(), http.MethodGet, c.BaseURL+path, nil)

			require.EqualError(t, err, "operation is unavailable on this server, which may run an older Nullify version than this CLI (API error 404 on "+path+")")
			var apiErr *apierror.APIError
			require.ErrorAs(t, err, &apiErr)
			require.True(t, apiErr.IsRouteMissing())
		})
	}
}
