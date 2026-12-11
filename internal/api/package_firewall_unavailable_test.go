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
	require.Len(t, routes, 39)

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
			require.EqualError(t, err, fmt.Sprintf("package firewall operation is unavailable on this server (API error 404 on %s)", path))
			var apiErr *apierror.APIError
			require.ErrorAs(t, err, &apiErr)
			require.True(t, apiErr.IsRouteMissing())
			require.Equal(t, method, apiErr.Method)
			require.Equal(t, 1, calls)
		})
	}
}
