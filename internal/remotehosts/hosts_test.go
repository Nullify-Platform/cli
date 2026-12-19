package remotehosts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStoreCRUDAndValidation(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "hosts.json"))

	// Empty list before file exists.
	hosts, err := store.List()
	require.NoError(t, err)
	require.Empty(t, hosts)

	// Add host with default transport ("daemon") and remote bin ("nullify").
	added, err := store.Add(HostConfig{
		Name:         "devbox",
		SSH:          "alice@devbox.internal",
		DefaultDir:   "~/code",
		DefaultAgent: "claude-code",
		Env:          map[string]string{"FOO": "bar"},
	})
	require.NoError(t, err)
	require.Equal(t, TransportDaemon, added.Transport)
	require.Equal(t, "nullify", added.RemoteBin)

	// Add second host with tmux transport.
	_, err = store.Add(HostConfig{
		Name:      "alpha",
		SSH:       "bob@alpha",
		Transport: TransportTmux,
	})
	require.NoError(t, err)

	// Verify sorted listing.
	hosts, err = store.List()
	require.NoError(t, err)
	require.Len(t, hosts, 2)
	require.Equal(t, "alpha", hosts[0].Name)
	require.Equal(t, "devbox", hosts[1].Name)

	// Lookup by alias and by SSH destination.
	got, err := store.Get("devbox")
	require.NoError(t, err)
	require.Equal(t, "alice@devbox.internal", got.SSH)
	require.Equal(t, "bar", got.Env["FOO"])

	matched, ok, err := store.LookupByNameOrSSH("alice@devbox.internal")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "devbox", matched.Name)

	// Update existing entry.
	updated, err := store.Add(HostConfig{
		Name:         "devbox",
		SSH:          "alice@devbox-2.internal",
		Transport:    TransportDaemon,
		DefaultAgent: "codex",
	})
	require.NoError(t, err)
	require.Equal(t, "alice@devbox-2.internal", updated.SSH)

	hosts, err = store.List()
	require.NoError(t, err)
	require.Len(t, hosts, 2)

	// File permissions must be 0600 on Unix.
	if runtime.GOOS != "windows" {
		info, sErr := os.Stat(store.Path())
		require.NoError(t, sErr)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	// Remove host and confirm ErrHostNotFound afterwards.
	require.NoError(t, store.Remove("devbox"))
	_, err = store.Get("devbox")
	require.ErrorIs(t, err, ErrHostNotFound)
	require.ErrorIs(t, store.Remove("devbox"), ErrHostNotFound)

	// Validation errors.
	badCases := []struct {
		cfg     HostConfig
		wantErr error
	}{
		{HostConfig{Name: "local", SSH: "user@host"}, ErrInvalidHostName},
		{HostConfig{Name: "../evil", SSH: "user@host"}, ErrInvalidHostName},
		{HostConfig{Name: "box", SSH: "-oProxyCommand=bad"}, ErrInvalidSSH},
		{HostConfig{Name: "box", SSH: "user@host;id"}, ErrInvalidSSH},
		{HostConfig{Name: "box", SSH: "user@host", Transport: "screen"}, ErrInvalidTransport},
		{HostConfig{Name: "box", SSH: "user@host", DefaultAgent: "unknown"}, ErrInvalidAgent},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "nullify;id"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "nullify|cat"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "nullify&bg"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "$(whoami)"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "`id`"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "/usr/bin/nullify\nid"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "/usr/bin/nullify\rid"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "/usr/bin/nullify\x00"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "/usr/bin/nullify 'arg'"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: `/usr/bin/"nullify"`}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "/usr/bin/nullify>out"}, ErrInvalidRemoteBin},
		{HostConfig{Name: "box", SSH: "user@host", RemoteBin: "-oProxyCommand=bad"}, ErrInvalidRemoteBin},
	}
	for _, tt := range badCases {
		_, err := store.Add(tt.cfg)
		require.ErrorIs(t, err, tt.wantErr)
	}

	// Valid absolute remote binary path succeeds.
	okHost, err := store.Add(HostConfig{
		Name:      "custombin",
		SSH:       "user@host",
		RemoteBin: "/opt/nullify-v2.1/bin/nullify",
	})
	require.NoError(t, err)
	require.Equal(t, "/opt/nullify-v2.1/bin/nullify", okHost.RemoteBin)
}

func TestDoctorAndInstallDaemon(t *testing.T) {
	cfg := HostConfig{
		Name:      "office2",
		SSH:       "dev@office2",
		Transport: TransportDaemon,
		RemoteBin: "nullify",
	}

	t.Run("happy path single round-trip", func(t *testing.T) {
		calls := 0
		runner := func(_ context.Context, args []string) (string, string, error) {
			calls++
			script := args[len(args)-1]
			require.Contains(t, script, "===NULLIFY_SECTION:OS===")
			require.Contains(t, script, "===NULLIFY_SECTION:LINGER===")
			return strings.Join([]string{
				"===NULLIFY_SECTION:OS===",
				"Linux",
				"===NULLIFY_SECTION:NULLIFY===",
				"/usr/local/bin/nullify",
				"1.2.3",
				"===NULLIFY_SECTION:DAEMON===",
				`{"running":true,"pid":4242}`,
				"===NULLIFY_SECTION:TMUX===",
				"/usr/bin/tmux",
				"tmux 3.4",
				"===NULLIFY_SECTION:CLIS===",
				"claude=1",
				"codex=1",
				"cursor-agent=0",
				"agy=1",
				"antigravity=0",
				"===NULLIFY_SECTION:DISK===",
				"10485760",
				"===NULLIFY_SECTION:LINGER===",
				"Linger=yes",
			}, "\n"), "", nil
		}

		report := Doctor(t.Context(), cfg, runner)
		require.Equal(t, 1, calls, "doctor must complete in a single SSH round-trip")
		require.True(t, report.SSHReachable)
		require.Equal(t, "Linux", report.OS)
		require.True(t, report.RemoteBinFound)
		require.Equal(t, "1.2.3", report.RemoteVersion)
		require.True(t, report.DaemonRunning)
		require.True(t, report.TmuxAvailable)
		require.Equal(t, int64(10485760), report.DiskFreeKB)
		require.NotNil(t, report.LingerEnabled)
		require.True(t, *report.LingerEnabled)
		require.True(t, report.InstalledCLIs["claude"])
		require.True(t, report.InstalledCLIs["codex"])
		require.False(t, report.InstalledCLIs["cursor-agent"])
		require.True(t, report.InstalledCLIs["agy"])
	})

	t.Run("ssh unreachable stops early", func(t *testing.T) {
		runner := func(_ context.Context, _ []string) (string, string, error) {
			return "", "Permission denied (publickey)", errors.New("exit status 255")
		}
		report := Doctor(t.Context(), cfg, runner)
		require.False(t, report.SSHReachable)
		require.Len(t, report.Checks, 1)
		require.Equal(t, "ssh", report.Checks[0].Name)
		require.Contains(t, report.Checks[0].Detail, "Permission denied")
	})

	t.Run("install daemon avoids racing service start and supports install-cli", func(t *testing.T) {
		var scripts []string
		runner := func(_ context.Context, args []string) (string, string, error) {
			scripts = append(scripts, args[len(args)-1])
			return "Daemon running", "", nil
		}

		out, err := InstallDaemon(t.Context(), cfg, false, runner)
		require.NoError(t, err)
		require.Equal(t, "Daemon running", out)
		require.Equal(t, "'nullify' daemon start", scripts[0])

		_, err = InstallDaemon(t.Context(), cfg, true, runner)
		require.NoError(t, err)
		require.Contains(t, scripts[1], "'nullify' daemon install-service")
		require.Contains(t, scripts[1], "daemon status --json")
		require.NotEqual(t, "'nullify' daemon install-service && 'nullify' daemon start", scripts[1])

		_, err = InstallDaemonWithOptions(t.Context(), cfg, InstallDaemonOptions{
			InstallService: true,
			InstallCLI:     true,
		}, runner)
		require.NoError(t, err)
		require.Contains(t, scripts[2], "install.sh")
		require.Contains(t, scripts[2], "'nullify' daemon install-service")
	})
}
