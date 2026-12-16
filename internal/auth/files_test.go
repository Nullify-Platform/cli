package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/statefile"
)

func authTestDir(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	require.NoError(t, ensureConfigDir())
	return filepath.Join(home, ".nullify")
}

func TestAuthFileLimits(t *testing.T) {
	for _, tt := range []struct {
		file string
		load func() error
		save func(string) error
	}{
		{"credentials.json", func() error { _, err := LoadCredentials(); return err }, func(value string) error {
			return SaveCredentials(Credentials{"acme": {AccessToken: value}})
		}},
		{"hosts.json", func() error { _, err := LoadHosts(); return err }, func(value string) error {
			return saveHosts(Hosts{"acme": {AuthHost: value}})
		}},
		{"config.json", func() error { _, err := LoadConfig(); return err }, func(value string) error {
			return SaveConfig(&Config{Host: value})
		}},
	} {
		t.Run(tt.file, func(t *testing.T) {
			path := filepath.Join(authTestDir(t), tt.file)
			require.NoError(t, tt.save("original"))
			before, err := os.ReadFile(path)
			require.NoError(t, err)
			require.ErrorIs(t, tt.save(strings.Repeat("x", maxAuthBytes)), statefile.ErrTooLarge)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, before, after)

			require.NoError(t, os.Truncate(path, maxAuthBytes+1))
			require.ErrorIs(t, tt.load(), statefile.ErrTooLarge)
			require.ErrorIs(t, tt.save("small"), statefile.ErrTooLarge)
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, int64(maxAuthBytes+1), info.Size())
		})
	}
}

func TestLoginChecksAllFilesBeforeSaving(t *testing.T) {
	dir := authTestDir(t)
	const host = "acme.nullify.ai"
	old := Credentials{host: {AccessToken: "old"}}
	require.NoError(t, SaveCredentials(old))
	require.NoError(t, SaveConfig(&Config{Host: host}))
	require.NoError(t, os.Truncate(filepath.Join(dir, "config.json"), maxAuthBytes+1))

	err := saveTenantLogin(host, &cliTokenResponse{AccessToken: "new"}, LoginOptions{})
	require.ErrorIs(t, err, statefile.ErrTooLarge)
	got, err := LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, old, got)
	require.NoFileExists(t, filepath.Join(dir, "hosts.json"))

	require.NoError(t, os.Remove(filepath.Join(dir, "config.json")))
	err = saveLogin(host, func(creds Credentials, hosts Hosts) {
		delete(creds, host)
		hosts[host] = HostConfig{AuthHost: strings.Repeat("x", maxAuthBytes)}
	})
	require.ErrorIs(t, err, statefile.ErrTooLarge)
	got, err = LoadCredentials()
	require.NoError(t, err)
	require.Equal(t, old, got)
	require.NoFileExists(t, filepath.Join(dir, "hosts.json"))
	require.NoFileExists(t, filepath.Join(dir, "config.json"))
}

func TestSelectOrgDoesNotPartiallySave(t *testing.T) {
	dir := authTestDir(t)
	const host = "acme.nullify.ai"
	old := Hosts{host: {AuthHost: RouterHost}}
	require.NoError(t, saveHosts(old))
	require.NoError(t, SaveCredentials(Credentials{}))
	require.NoError(t, os.Truncate(filepath.Join(dir, "credentials.json"), maxAuthBytes+1))

	org := Org{Host: host, Name: "acme", Key: "githubId", ID: "42"}
	require.ErrorIs(t, SelectOrg(org), statefile.ErrTooLarge)
	require.ErrorIs(t, RememberOrg(org), statefile.ErrTooLarge)
	require.ErrorIs(t, DeleteHostCredentials(host), statefile.ErrTooLarge)
	got, err := LoadHosts()
	require.NoError(t, err)
	require.Equal(t, old, got)
	require.NoFileExists(t, filepath.Join(dir, "config.json"))
}
