package managed

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManagedPackageManagerPaths(t *testing.T) {
	p := filepath.Join(t.TempDir(), "npm")
	s := Settings{RequiredGuardrails: Guardrails{PackageManagerPaths: map[string]string{"npm": p}, PackagePolicy: true, PackagePolicyUnavailable: UnavailableDeny}}
	s.Permissions.DisableBypassPermissionsMode = DisableBypass
	require.Error(t, s.validate())
	s.RequiredGuardrails.PackageGateway = "tenant.pkg.example"
	require.NoError(t, s.validate())
	s.RequiredGuardrails.PackageManagerPaths = map[string]string{"npm": "local/npm"}
	require.Error(t, s.validate())
	s.RequiredGuardrails.PackageManagerPaths = map[string]string{"../npm": p}
	require.Error(t, s.validate())
}

func TestManagedPackageProjectOverrides(t *testing.T) {
	t.Setenv("VIRTUAL_ENV", "")
	dir := t.TempDir()
	project := filepath.Join(dir, "repo")
	sub := filepath.Join(project, "sub")
	require.NoError(t, os.MkdirAll(sub, 0700))
	for _, tt := range []struct{ eco, file, data string }{
		{"npm", ".npmrc", "@acme:registry=https://user:secret@other/"},
		{"npm", ".yarnrc.yml", "npmRegistryServer: https://other"},
		{"pypi", "pyproject.toml", "[[tool.uv.index]]\nname = 'other'"},
		{"conda", ".condarc", "channels: [other]"},
	} {
		file := filepath.Join(project, tt.file)
		require.NoError(t, os.WriteFile(file, []byte(tt.data), 0600))
		err := CheckProjectSources(sub, dir, tt.eco)
		require.ErrorIs(t, err, errProjectSource)
		require.NotContains(t, err.Error(), "secret")
		require.NoError(t, os.Remove(file))
	}
	require.NoError(t, os.WriteFile(filepath.Join(project, ".npmrc"), []byte("audit=false\n"), 0600))
	require.NoError(t, CheckProjectSources(sub, dir, "npm"))
	require.NoError(t, os.WriteFile(filepath.Join(project, ".npmrc"), make([]byte, maxFileBytes+1), 0600))
	require.ErrorIs(t, CheckProjectSources(sub, dir, "npm"), errProjectSource)
}
