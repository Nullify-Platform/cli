package cmd

import (
	"cmp"
	"testing"
	"time"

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

// 'auth switch' says why a host is invalid.
func TestAuthSwitchInvalidHost(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		wantErr string
	}{
		{name: "self-hosted over http", host: "http://nullify.example.com", wantErr: "must use https"},
		{name: "self-hosted dashboard URL", host: "https://nullify.example.com/findings", wantErr: "whose path is / or ends in /api"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			resetCommandFlags(t)
			host = tt.host

			require.ErrorContains(t, switchCmd.RunE(switchCmd, nil), tt.wantErr)
		})
	}
}

// The configured-hosts list marks the configured host in whatever form
// config.json holds it, as install.sh writes the --host value unchanged.
func TestListConfiguredHostsMarksTheConfiguredHost(t *testing.T) {
	tests := []struct {
		name       string
		configHost string
		credsHost  string
		wantLine   string
	}{
		{name: "self-hosted with its scheme", configHost: "https://api.nullify.example.com", credsHost: "api.nullify.example.com/", wantLine: "* api.nullify.example.com/"},
		{name: "self-hosted with a proxy path and its scheme", configHost: "https://tools.example.com/nullify/api/", credsHost: "tools.example.com/nullify/api", wantLine: "* tools.example.com/nullify/api"},
		{name: "nullify.ai instance with its scheme", configHost: "https://acme.nullify.ai", credsHost: "acme.nullify.ai", wantLine: "* acme.nullify.ai"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			require.NoError(t, auth.SaveConfig(&auth.Config{Host: tt.configHost}))
			require.NoError(t, auth.SaveHostCredentials(tt.credsHost, auth.HostCredentials{AccessToken: "t", ExpiresAt: time.Now().Add(time.Hour).Unix()}))

			require.Contains(t, captureStdout(t, listConfiguredHosts), tt.wantLine)
		})
	}
}

func TestLoginOptionsNoBrowser(t *testing.T) {
	tests := []struct {
		name string
		flag string
		ssh  string
		want bool
	}{
		{name: "a local desktop", want: false},
		{name: "over ssh", ssh: "10.0.0.1 22 10.0.0.2 22", want: true},
		{name: "over ssh with the browser asked for", flag: "false", ssh: "10.0.0.1 22 10.0.0.2 22", want: false},
		{name: "asked for", flag: "true", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SSH_CONNECTION", tt.ssh)
			t.Setenv("SSH_TTY", "")
			t.Setenv("DISPLAY", ":0")
			resetFlags(t, loginCmd)
			t.Cleanup(func() { resetFlags(t, loginCmd) })
			require.NoError(t, loginCmd.Flags().Set("no-browser", cmp.Or(tt.flag, "false")))
			loginCmd.Flags().Lookup("no-browser").Changed = tt.flag != ""

			require.Equal(t, tt.want, loginOptions(loginCmd).NoBrowser)
		})
	}
}
