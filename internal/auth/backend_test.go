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
	for _, name := range []string{"gateway", "claude-code", "codex", "cursor-agent", "antigravity", "websocket"} {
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

func TestBackendPrecedenceAndHostChange(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg, err := ResolveBackend("", "codex")
	require.NoError(t, err)
	require.Equal(t, "codex", cfg.Backend)
	_, err = LoadConfig()
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, SelectBackend("claude-code"))
	require.NoError(t, SelectHost("acme.nullify.ai"))
	cfg, err = ResolveBackend("websocket", "codex")
	require.NoError(t, err)
	require.Equal(t, "websocket", cfg.Backend)
	cfg, err = ResolveBackend("", "codex")
	require.NoError(t, err)
	require.Equal(t, Config{Host: "acme.nullify.ai", Backend: "claude-code"}, *cfg)
}

func TestOrgRecommendation(t *testing.T) {
	a := Org{Name: "a", Key: "githubOwnerId", ID: "1"}
	b := Org{Name: "b", Key: "githubOwnerId", ID: "2"}
	list := OrgList{Orgs: []Org{a, b}}
	for _, tt := range []struct {
		name string
		in   OrgInputs
		want Org
	}{
		{"default", OrgInputs{DefaultOrg: "a"}, a},
		{"saved", OrgInputs{DefaultOrg: "a", Stored: &OrgPick{Key: b.Key, ID: b.ID}}, b},
		{"flag", OrgInputs{DefaultOrg: "a", Flag: "b"}, b},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveOrg("acme.nullify.ai", list, tt.in)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestBackendOptionsPersistenceAndFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	opts, err := LoadBackendOptions()
	require.NoError(t, err)
	require.Equal(t, BackendOptions{}, opts)

	require.NoError(t, SelectBackendWithOptions(BackendClaudeCode, new(true), new(true)))
	cfg, opts, err := ResolveBackendWithOptions("", "")
	require.NoError(t, err)
	require.Equal(t, BackendClaudeCode, cfg.Backend)
	require.True(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)

	require.NoError(t, saveLogin("acme.nullify.ai", func(Credentials, Hosts) {}))
	cfg, opts, err = ResolveBackendWithOptions("", "")
	require.NoError(t, err)
	require.Equal(t, "acme.nullify.ai", cfg.Host)
	require.Equal(t, BackendClaudeCode, cfg.Backend)
	require.True(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)

	require.NoError(t, SelectBackendWithOptions("", new(false), nil))
	opts, err = LoadBackendOptions()
	require.NoError(t, err)
	require.False(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)

	require.Error(t, SelectBackendWithOptions("nonexistent", new(true), new(false)))
	opts, err = LoadBackendOptions()
	require.NoError(t, err)
	require.False(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)

	backendPath := filepath.Join(os.Getenv("HOME"), ".nullify", "backend.json")
	info, err := os.Stat(backendPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestBackendOptionsFallbackFromConfigJSON(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := filepath.Join(os.Getenv("HOME"), ".nullify")
	require.NoError(t, os.MkdirAll(dir, 0700))
	cfgPath := filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{"host":"acme.nullify.ai","backend":"cursor-agent","viaGateway":true,"codingMode":true}`), 0600))

	cfg, opts, err := ResolveBackendWithOptions("", "")
	require.NoError(t, err)
	require.Equal(t, BackendCursorAgent, cfg.Backend)
	require.True(t, opts.ViaGateway)
	require.True(t, opts.CodingMode)
}
