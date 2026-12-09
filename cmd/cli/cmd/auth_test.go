package cmd

import (
	"testing"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/stretchr/testify/require"
)

func TestResolveLoginHost(t *testing.T) {
	tests := []struct {
		name       string
		flagHost   string
		envHost    string
		configHost string
		want       string
		wantErr    bool
	}{
		{name: "defaults to the router", want: "nullify.ai"},
		{name: "configured tenant", configHost: "acme.nullify.ai", want: "acme.nullify.ai"},
		{name: "configured api tenant", configHost: "api.acme.nullify.ai", want: "acme.nullify.ai"},
		{name: "flag wins over config", flagHost: "beta.nullify.ai", configHost: "acme.nullify.ai", want: "beta.nullify.ai"},
		{name: "router alias flag", flagHost: "https://app.nullify.ai", configHost: "acme.nullify.ai", want: "nullify.ai"},
		{name: "api router alias", flagHost: "api.nullify.ai", want: "nullify.ai"},
		{name: "invalid flag", flagHost: "http://acme.example.com", wantErr: true},
		{name: "self-hosted flag", flagHost: "https://nullify.example.com", configHost: "acme.nullify.ai", want: "nullify.example.com/"},
		{name: "self-hosted api host flag", flagHost: "https://api.nullify.example.com", want: "api.nullify.example.com/"},
		{name: "configured self-hosted host", configHost: "nullify.example.com/api", want: "nullify.example.com/api"},
		{name: "configured self-hosted host as install.sh writes it", configHost: "https://api.nullify.example.com", want: "api.nullify.example.com/"},
		{name: "env wins over config", envHost: "beta.nullify.ai", configHost: "acme.nullify.ai", want: "beta.nullify.ai"},
		{name: "flag wins over env", flagHost: "gamma.nullify.ai", envHost: "beta.nullify.ai", want: "gamma.nullify.ai"},
		{name: "invalid env is an error, not a fallback", envHost: "http://acme.example.com", configHost: "acme.nullify.ai", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("NULLIFY_HOST", tt.envHost)
			resetCommandFlags(t)
			host = tt.flagHost
			if tt.configHost != "" {
				require.NoError(t, auth.SaveConfig(&auth.Config{Host: tt.configHost}))
			}

			got, err := resolveLoginHost()
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestResolveHostForAuthHonoursNullifyHost(t *testing.T) {
	tests := []struct {
		name       string
		flagHost   string
		envHost    string
		configHost string
		want       string
		wantErr    bool
	}{
		{name: "configured host", configHost: "acme.nullify.ai", want: "acme.nullify.ai"},
		{name: "env wins over config", envHost: "beta.nullify.ai", configHost: "acme.nullify.ai", want: "beta.nullify.ai"},
		{name: "flag wins over env", flagHost: "gamma.nullify.ai", envHost: "beta.nullify.ai", want: "gamma.nullify.ai"},
		{name: "invalid env is an error, not a fallback", envHost: "http://acme.example.com", configHost: "acme.nullify.ai", wantErr: true},
		{name: "self-hosted env", envHost: "nullify.example.com", configHost: "acme.nullify.ai", want: "nullify.example.com/"},
		{name: "nothing set", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("NULLIFY_HOST", tt.envHost)
			resetCommandFlags(t)
			host = tt.flagHost
			if tt.configHost != "" {
				require.NoError(t, auth.SaveConfig(&auth.Config{Host: tt.configHost}))
			}

			got, err := resolveHostForAuth()
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
