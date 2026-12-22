package auth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/remotehosts"
)

func TestLoginBindingsAndRemoteHostsAreIndependent(t *testing.T) {
	authTestDir(t)
	const tenant = "acme.nullify.ai"
	bind := func(HostConfig) HostConfig { return HostConfig{AuthHost: RouterHost} }
	store, err := remotehosts.DefaultStore()
	require.NoError(t, err)

	require.NoError(t, UpdateHostConfig(tenant, bind))
	box, err := store.Add(remotehosts.HostConfig{Name: "box", SSH: "me@box"})
	require.NoError(t, err)

	bindings, err := LoadHosts()
	require.NoError(t, err)
	require.Equal(t, Hosts{tenant: {AuthHost: RouterHost}}, bindings)

	require.NoError(t, UpdateHostConfig("beta.nullify.ai", bind))
	servers, err := store.List()
	require.NoError(t, err)
	require.Equal(t, []remotehosts.HostConfig{box}, servers)
}

func TestLoadHostsSaysHowToRecover(t *testing.T) {
	for _, tt := range []struct {
		name   string
		damage func(path string) error
	}{
		{"a list of remote hosts", func(path string) error {
			return os.WriteFile(path, []byte(`{"hosts":[{"name":"box"}]}`), 0o600)
		}},
		{"too large", func(path string) error {
			return os.WriteFile(path, make([]byte, maxAuthBytes+1), 0o600)
		}},
		{"not a regular file", func(path string) error { return os.Mkdir(path, 0o700) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.damage(filepath.Join(authTestDir(t), "hosts.json")))

			_, err := LoadHosts()

			require.ErrorContains(t, err, "hosts.json")
			require.ErrorContains(t, err, "remove the file and log in again with 'nullify auth login'")
		})
	}
}
