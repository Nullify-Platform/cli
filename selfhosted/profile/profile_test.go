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

func TestNameFor(t *testing.T) {
	const eks = "arn-aws-eks-ap-southeast-2-123456789012-cluster-platform-security-"
	stored := []profile.Install{
		{Name: "prod", KubeContext: "prod", ClusterID: "c-1", Namespace: "nullify", Release: "nullify"},
		{Name: "lab", KubeContext: "lab"},
		{Name: eks[:63], KubeContext: eks + "blue", ClusterID: "c-2", Namespace: "nullify", Release: "nullify"},
	}
	for _, tt := range []struct {
		name    string
		base    string
		install profile.Install
		want    string
	}{
		{name: "the same install again", base: "prod", want: "prod",
			install: profile.Install{KubeContext: "prod", ClusterID: "c-1", Namespace: "nullify", Release: "nullify"}},
		{name: "the same install through a renamed context", base: "prod-admin", want: "prod",
			install: profile.Install{KubeContext: "prod-admin", ClusterID: "c-1", Namespace: "nullify", Release: "nullify"}},
		{name: "another namespace on the same context", base: "prod", want: "prod-c39f2e25",
			install: profile.Install{KubeContext: "prod", ClusterID: "c-1", Namespace: "nullify-test", Release: "nullify"}},
		{name: "a stored profile with only a context", base: "lab", want: "lab",
			install: profile.Install{KubeContext: "lab", ClusterID: "c-3", Namespace: "nullify", Release: "nullify"}},
		{name: "two contexts with the same first 63 characters", base: eks + "green", want: eks[:54] + "-f89eaf27",
			install: profile.Install{KubeContext: eks + "green", ClusterID: "c-4", Namespace: "nullify", Release: "nullify"}},
		{name: "a new install", base: "staging", want: "staging",
			install: profile.Install{KubeContext: "staging", ClusterID: "c-5", Namespace: "nullify", Release: "nullify"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := &profile.File{Installs: stored}

			got := f.NameFor(tt.base, tt.install)

			require.Equal(t, tt.want, got)
			require.True(t, profile.ValidName(got))
		})
	}
}

func TestLoadRefusesInvalidProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "installs.yaml")
	require.NoError(t, os.WriteFile(path, []byte("installs:\n- name: x\n  region: mars\n"), 0o600))
	_, err := profile.Open(path).Load()
	require.ErrorIs(t, err, profile.ErrInvalidConfig)
}

func TestSelectedAirgapped(t *testing.T) {
	tests := []struct {
		name    string
		store   string // installs.yaml; empty: no file
		env     string
		install string
		want    bool
	}{
		{name: "no store", want: false},
		{name: "current profile online", store: "current: online\ninstalls:\n- name: online\n- name: offline\n  connectivity: airgapped\n", want: false},
		{name: "environment selects offline", store: "current: online\ninstalls:\n- name: online\n- name: offline\n  connectivity: airgapped\n", env: "offline", want: true},
		{name: "flag wins over the environment", store: "current: online\ninstalls:\n- name: online\n- name: offline\n  connectivity: airgapped\n", env: "online", install: "offline", want: true},
		{name: "flag selects online", store: "current: offline\ninstalls:\n- name: online\n- name: offline\n  connectivity: airgapped\n", install: "online", want: false},
		{name: "unknown profile fails closed", store: "installs:\n- name: online\n", install: "missing", want: true},
		{name: "unreadable store fails closed", store: "installs: [", want: true},
		{name: "invalid profile fails closed", store: "installs:\n- name: x\n  region: mars\n", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useStore(t, tt.store, tt.env)

			require.Equal(t, tt.want, profile.SelectedAirgapped(tt.install))
		})
	}
}

// useStore points the default store at a new home with installs.yaml store,
// or with no file when store is empty, and sets $NULLIFY_SELFHOSTED_INSTALL
// to env.
func useStore(t *testing.T, store, env string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv(profile.EnvInstall, env)
	path, err := profile.DefaultPath()
	require.NoError(t, err)
	if store == "" {
		return
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(store), 0o600))
}

func TestSelectedKubeContext(t *testing.T) {
	store := "current: a\ninstalls:\n- name: a\n  kubeContext: ctx-a\n- name: b\n  kubeContext: ctx-b\n- name: c\n"
	tests := []struct {
		name    string
		store   string
		env     string
		install string
		want    string
		wantErr error
	}{
		{name: "no store"},
		{name: "current profile", store: store, want: "ctx-a"},
		{name: "environment", store: store, env: "b", want: "ctx-b"},
		{name: "flag wins over the environment", store: store, env: "b", install: "a", want: "ctx-a"},
		{name: "profile without a context", store: store, install: "c"},
		{name: "unknown profile", store: store, install: "missing", wantErr: profile.ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useStore(t, tt.store, tt.env)

			got, err := profile.SelectedKubeContext(tt.install)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}
