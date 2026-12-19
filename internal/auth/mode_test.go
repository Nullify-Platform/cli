package auth

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseAndValidatePersonaMode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		raw     string
		want    PersonaMode
		wantErr error
	}{
		{name: "dev", raw: "dev", want: ModeDev},
		{name: "developer uppercase", raw: "  DEVELOPER ", want: ModeDev},
		{name: "sec", raw: "sec", want: ModeSec},
		{name: "security", raw: "security", want: ModeSec},
		{name: "appsec", raw: "AppSec", want: ModeSec},
		{name: "secops", raw: "secops", want: ModeSec},
		{name: "empty", raw: "", wantErr: ErrInvalidMode},
		{name: "unknown", raw: "admin", wantErr: ErrInvalidMode},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParsePersonaMode(tt.raw)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}

	require.Equal(t, "Developer", ModeDev.Label())
	require.Equal(t, "DEV", ModeDev.ShortLabel())
	require.Equal(t, "Security Engineer", ModeSec.Label())
	require.Equal(t, "SEC", ModeSec.ShortLabel())
	require.Equal(t, "", PersonaMode("other").Label())
	require.Equal(t, "", PersonaMode("other").ShortLabel())
}

func TestModePersistencePreservesConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	loaded, err := LoadMode()
	require.NoError(t, err)
	require.Equal(t, PersonaMode(""), loaded)

	resolved, err := ResolveMode("", "")
	require.NoError(t, err)
	require.Equal(t, ModeDev, resolved)

	require.NoError(t, SaveConfig(&Config{
		Host:    "acme.nullify.ai",
		Backend: "codex",
		Adapter: []string{"/usr/local/bin/adapter", "--stdio"},
	}))

	require.NoError(t, SelectMode(ModeSec))

	loaded, err = LoadMode()
	require.NoError(t, err)
	require.Equal(t, ModeSec, loaded)

	resolved, err = ResolveMode("", ModeDev)
	require.NoError(t, err)
	require.Equal(t, ModeSec, resolved)

	resolved, err = ResolveMode(ModeDev, ModeSec)
	require.NoError(t, err)
	require.Equal(t, ModeDev, resolved)

	cfg, err := LoadConfig()
	require.NoError(t, err)
	require.Equal(t, "acme.nullify.ai", cfg.Host)
	require.Equal(t, "codex", cfg.Backend)
	require.Equal(t, []string{"/usr/local/bin/adapter", "--stdio"}, cfg.Adapter)
	require.Equal(t, ModeSec, cfg.Mode)

	// Updating host or backend must preserve saved persona mode.
	require.NoError(t, SelectHost("beta.nullify.ai"))
	require.NoError(t, SelectBackend(BackendGateway))
	loaded, err = LoadMode()
	require.NoError(t, err)
	require.Equal(t, ModeSec, loaded)
	cfg, err = LoadConfig()
	require.NoError(t, err)
	require.Equal(t, "beta.nullify.ai", cfg.Host)
	require.Equal(t, BackendGateway, cfg.Backend)
	require.Equal(t, ModeSec, cfg.Mode)

	path := filepath.Join(os.Getenv("HOME"), ".nullify", "config.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestModeInvalidFailsClosed(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.ErrorIs(t, SelectMode("invalid"), ErrInvalidMode)

	dir := filepath.Join(os.Getenv("HOME"), ".nullify")
	require.NoError(t, os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"host":"acme.nullify.ai","mode":"invalid"}`), 0600))

	_, err := LoadMode()
	require.ErrorIs(t, err, ErrInvalidMode)

	require.NoError(t, os.WriteFile(path, []byte(`not json`), 0600))
	_, err = LoadMode()
	require.Error(t, err)
	require.Error(t, SelectMode(ModeDev))
}

func TestSelectModeInCustomDir(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, SelectModeIn(dir, ModeSec))

	got, err := LoadModeIn(dir)
	require.NoError(t, err)
	require.Equal(t, ModeSec, got)

	resolved, err := ResolveModeIn(dir, "", ModeDev)
	require.NoError(t, err)
	require.Equal(t, ModeSec, resolved)
}
