package auth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBackendConfigAcrossRestarts(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg, err := BackendConfig()
	require.NoError(t, err)
	require.Equal(t, "websocket", cfg.Backend)
	require.NoError(t, SaveConfig(&Config{Host: "fixture.nullify.ai"}))
	cfg, err = BackendConfig()
	require.NoError(t, err)
	require.Equal(t, "websocket", cfg.Backend, "old host-only config")
	for _, name := range []string{"claude-code", "codex", "websocket"} {
		require.NoError(t, SelectBackend(name))
		cfg, err = BackendConfig()
		require.NoError(t, err)
		require.Equal(t, name, cfg.Backend)
		require.Equal(t, "fixture.nullify.ai", cfg.Host)
	}
	cfg.Adapter = []string{"/local/fixture-adapter", "literal argument"}
	require.NoError(t, SaveConfig(cfg))
	require.NoError(t, SelectBackend("adapter"))
	require.NoError(t, saveLogin("another.nullify.ai", func(Credentials, Hosts) {}))
	cfg, err = BackendConfig()
	require.NoError(t, err)
	require.Equal(t, "adapter", cfg.Backend, "login preserves backend")
	require.Equal(t, []string{"/local/fixture-adapter", "literal argument"}, cfg.Adapter)
	require.Equal(t, "another.nullify.ai", cfg.Host)
	path := filepath.Join(os.Getenv("HOME"), ".nullify", "config.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestBackendInvalidSelectionDoesNotPersist(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	require.NoError(t, SaveConfig(&Config{Host: "fixture.nullify.ai", Backend: "codex"}))
	for _, name := range []string{"unknown", "adapter", "codex extra", ""} {
		require.Error(t, SelectBackend(name))
		cfg, err := BackendConfig()
		require.NoError(t, err)
		require.Equal(t, "codex", cfg.Backend)
	}
	path := filepath.Join(os.Getenv("HOME"), ".nullify", "config.json")
	require.NoError(t, os.WriteFile(path, []byte("broken config"), 0600))
	_, err := BackendConfig()
	require.Error(t, err)
	require.Error(t, SelectBackend("websocket"))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "broken config", string(data))
}

func TestConcurrentBackendSelectionAndLoginPreserveBothChanges(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	adapter := []string{"/fixture/adapter", "--fixture"}
	require.NoError(t, SaveConfig(&Config{Host: "fixture.nullify.ai", Adapter: adapter}))

	start := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-start
		results <- saveLogin("other.nullify.ai", func(Credentials, Hosts) {})
	}()
	go func() {
		<-start
		results <- SelectBackend("adapter")
	}()
	close(start)
	first, second := <-results, <-results
	require.NoError(t, first)
	require.NoError(t, second)

	cfg, err := BackendConfig()
	require.NoError(t, err)
	require.Equal(t, &Config{Host: "other.nullify.ai", Backend: "adapter", Adapter: adapter}, cfg)
}
