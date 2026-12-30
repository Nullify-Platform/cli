package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/managed"
)

func TestConfiguredCABundle(t *testing.T) {
	dir := t.TempDir()
	file := func(name string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte("pem"), 0o600))
		return path
	}
	flag, env, policy, saved := file("flag.pem"), file("env.pem"), file("policy.pem"), file("saved.pem")
	missing := filepath.Join(dir, "missing.pem")
	const install = "https://nullify.example.com/api"

	tests := []struct {
		name, flag, env, policy, saved, host string

		want     string
		wantErr  error
		wantText string
	}{
		{name: "none", host: install},
		{name: "flag wins", flag: flag, env: env, policy: policy, saved: saved, host: install, want: flag},
		{name: "environment before the policy", env: env, policy: policy, saved: saved, host: install, want: env},
		{name: "policy before the saved file", policy: policy, saved: saved, host: install, want: policy},
		{name: "saved with the host", saved: saved, host: install, want: saved},
		{name: "another host", saved: saved, host: "https://other.example.com/api"},
		{name: "no host", saved: saved},
		{name: "relative path", env: "env.pem", host: install, want: env},
		{name: "flag file is missing", flag: missing, host: install, wantErr: os.ErrNotExist, wantText: "--ca-bundle"},
		{name: "saved file is missing", saved: missing, host: install, wantErr: os.ErrNotExist, wantText: "the sign-in to nullify.example.com/api"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetCommandFlags(t)
			oldSettings, oldBundle := managedSettings, caBundle
			t.Cleanup(func() { managedSettings, caBundle = oldSettings, oldBundle })
			t.Setenv("HOME", t.TempDir())
			t.Chdir(dir)
			require.NoError(t, auth.SaveCABundle("nullify.example.com/api", tt.saved))
			t.Setenv("NULLIFY_HOST", tt.host)
			t.Setenv("NULLIFY_CA_BUNDLE", tt.env)
			caBundle = tt.flag
			managedSettings = &managed.Settings{CABundle: tt.policy, Files: []string{"managed.json"}}

			got, err := configuredCABundle(t.Context())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			require.Contains(t, errorText(err), tt.wantText)
		})
	}
}

func TestRememberCABundle(t *testing.T) {
	resetCommandFlags(t)
	oldBundle := caBundle
	t.Cleanup(func() { caBundle = oldBundle })
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_CA_BUNDLE", "")
	require.NoError(t, auth.UpdateHostConfig("acme.nullify.ai", func(auth.HostConfig) auth.HostConfig {
		return auth.HostConfig{AuthHost: auth.RouterHost}
	}))

	for _, tt := range []struct{ entered, want string }{
		{"/etc/ssl/first.pem", "/etc/ssl/first.pem"},
		{"", "/etc/ssl/first.pem"},
		{"/etc/ssl/second.pem", "/etc/ssl/second.pem"},
	} {
		caBundle = tt.entered
		require.NoError(t, rememberCABundle("acme.nullify.ai"))

		for _, host := range []string{"acme.nullify.ai", auth.RouterHost} {
			got, err := auth.CABundleFor(host)
			require.NoError(t, err)
			require.Equal(t, tt.want, got, host)
		}
		other, err := auth.CABundleFor("nullify.example.com/api")
		require.NoError(t, err)
		require.Empty(t, other)
	}
}
