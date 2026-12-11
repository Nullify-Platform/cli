package cmd

import (
	"testing"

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
		{name: "a self-hosted instance uses the default router", authHost: "api.acme.example.com", want: "https://api.nullify.ai/mcp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := managedMCPURL(tt.authHost)

			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.want, got)
		})
	}
}
