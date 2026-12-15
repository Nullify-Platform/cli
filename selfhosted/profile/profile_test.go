package profile_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/profile"
)

func TestStoreRoundTrip(t *testing.T) {
	store := profile.Open(filepath.Join(t.TempDir(), "nested", "installs.yaml"))

	f, err := store.Load()
	require.NoError(t, err)
	require.Empty(t, f.Installs)

	require.NoError(t, f.Put(profile.Install{Name: "prod", Host: "https://nullify.example.com/api", KubeContext: "prod", Region: "eu"}, false))
	require.NoError(t, f.Put(profile.Install{Name: "lab", Connectivity: profile.Airgapped}, false))
	require.Equal(t, "prod", f.Current)
	require.ErrorIs(t, f.Put(profile.Install{Name: "prod"}, false), profile.ErrExists)
	require.NoError(t, f.Put(profile.Install{Name: "prod", KubeContext: "prod-2"}, true))
	require.NoError(t, store.Save(f))

	if runtime.GOOS != "windows" {
		info, err := os.Stat(store.Path())
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	loaded, err := store.Load()
	require.NoError(t, err)
	require.Equal(t, f, loaded)

	require.NoError(t, loaded.Use("lab"))
	selected, ok, err := loaded.Select("")
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, selected.Airgapped())

	require.NoError(t, loaded.Remove("lab"))
	require.Empty(t, loaded.Current)
	require.ErrorIs(t, loaded.Remove("lab"), profile.ErrNotFound)
	require.ErrorIs(t, loaded.Use("lab"), profile.ErrNotFound)
	_, _, err = loaded.Select("lab")
	require.ErrorIs(t, err, profile.ErrNotFound)
	_, ok, err = loaded.Select("")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestValidate(t *testing.T) {
	require.ErrorIs(t, profile.Install{Name: "../x"}.Validate(), profile.ErrInvalidName)
	require.ErrorIs(t, profile.Install{Name: "a", Connectivity: "offline"}.Validate(), profile.ErrInvalidConfig)
	require.ErrorIs(t, profile.Install{Name: "a", Region: "ap"}.Validate(), profile.ErrInvalidConfig)
	require.NoError(t, profile.Install{Name: "a.b_c-1", Region: "us", Connectivity: profile.Connected}.Validate())
}

func TestLoadRefusesInvalidProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installs.yaml")
	require.NoError(t, os.WriteFile(path, []byte("installs:\n- name: x\n  region: mars\n"), 0o600))
	_, err := profile.Open(path).Load()
	require.ErrorIs(t, err, profile.ErrInvalidConfig)
}

func TestSelectedAirgapped(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(profile.EnvInstall, "")
	require.False(t, profile.SelectedAirgapped())

	store, err := profile.Default()
	require.NoError(t, err)
	f := &profile.File{}
	require.NoError(t, f.Put(profile.Install{Name: "online"}, false))
	require.NoError(t, f.Put(profile.Install{Name: "offline", Connectivity: profile.Airgapped}, false))
	require.NoError(t, store.Save(f))
	require.False(t, profile.SelectedAirgapped())

	t.Setenv(profile.EnvInstall, "offline")
	require.True(t, profile.SelectedAirgapped())
}
