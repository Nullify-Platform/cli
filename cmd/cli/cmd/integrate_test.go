package cmd

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestManagedMCPURL(t *testing.T) {
	tests := []struct {
		name     string
		authHost string
		want     string
	}{
		{name: "signed in through the production router", authHost: "api.nullify.ai", want: "https://api.nullify.ai/mcp"},
		{name: "signed in through the UAT router", authHost: "api.router.dev.nullify.ai", want: "https://api.router.dev.nullify.ai/mcp"},
		{name: "no sign-in uses the default router", authHost: "", want: "https://api.nullify.ai/mcp"},
		{name: "a Nullify host with no saved sign-in uses the default router", authHost: "acme.nullify.ai", want: "https://api.nullify.ai/mcp"},
		{name: "a self-hosted installation has no hosted server", authHost: "nullify.example.com/api", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := managedMCPURL(tt.authHost)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestIntegrateManagedVariants(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		wantRequests []string
		wantReason   int
		wantHosted   int
		wantLocal    int
	}{
		{name: "a self-hosted installation", host: "https://nullify.example.com/api", wantReason: 1},
		{
			name:         "a sign-in through Nullify",
			host:         "nullify.ai",
			wantRequests: []string{"https://api.nullify.ai/mcp"},
			wantHosted:   1,
			wantLocal:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("NULLIFY_HOST", tt.host)
			flags, transport := integrateFlags, http.DefaultTransport
			t.Cleanup(func() { integrateFlags, http.DefaultTransport = flags, transport })
			integrateFlags.managed, integrateFlags.print, integrateFlags.os = true, true, "linux"

			var requests []string
			http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				requests = append(requests, r.URL.String())
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Status:     "401 Unauthorized",
					Header:     http.Header{"Www-Authenticate": {`Bearer resource_metadata="https://api.nullify.ai/meta"`}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			})
			cmd := &cobra.Command{}
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetContext(t.Context())

			require.ErrorIs(t, integrateCmd.RunE(cmd, []string{"cursor"}), nil)

			require.Equal(t, tt.wantRequests, requests)
			require.Equal(t, tt.wantReason, strings.Count(out.String(), "Your Nullify is self-hosted"))
			require.Equal(t, tt.wantHosted, strings.Count(out.String(), "Variant A: hosted"))
			require.Equal(t, tt.wantLocal, strings.Count(out.String(), "Variant B: local"))
		})
	}
}
