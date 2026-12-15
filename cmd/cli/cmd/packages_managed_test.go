package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/stretchr/testify/require"
)

func TestPackageShimDispatch(t *testing.T) {
	for name := range packageManagers {
		shim := name
		if runtime.GOOS == "windows" {
			shim += ".exe"
		}
		args, ok := packageShimArgs([]string{filepath.Join(t.TempDir(), shim), "install", "--managed=false", "--help", "with space", "$(literal)"})
		require.True(t, ok)
		require.Equal(t, []string{"packages", "run", "--managed", "--", name, "install", "--managed=false", "--help", "with space", "$(literal)"}, args)
	}
	_, ok := packageShimArgs([]string{"nullify", "packages", "run"})
	require.False(t, ok)
}

func TestManagedPackagesRequireEnrollmentAndPin(t *testing.T) {
	args := []string{"npm", "--version"}
	require.NoError(t, validateManagedRun(nil, args, false, nil))
	require.ErrorIs(t, validateManagedRun(nil, args, true, nil), errManagedPackage)
	settings := &managed.Settings{Files: []string{"test"}}
	require.ErrorIs(t, validateManagedRun(settings, args, true, nil), errManagedPackage)
	settings.RequiredGuardrails.PackageGateway = "tenant.pkg.example"
	dir := t.TempDir()
	path := filepath.Join(dir, "npm")
	require.NoError(t, os.WriteFile(path, []byte("fake manager"), 0700))
	t.Setenv("PATH", dir)
	require.ErrorIs(t, validateManagedRun(settings, args, false, nil), errManagedPackage)
	settings.RequiredGuardrails.PackageManagerPaths = map[string]string{"npm": "npm"}
	require.ErrorIs(t, validateManagedRun(settings, args, true, nil), errManagedPackage)
	settings.RequiredGuardrails.PackageManagerPaths["npm"] = path
	require.NoError(t, os.Chmod(path, 0777))
	require.ErrorIs(t, validateManagedRun(settings, args, true, nil), errManagedPackage)
}

func TestManagedPackageSources(t *testing.T) {
	const host = "tenant.pkg.example"
	for _, args := range [][]string{
		{"npm", "info", "demo", "--registry=https://user:secret@registry.npmjs.org"},
		{"yarn", "config", "set", "npmRegistryServer", "other"},
		{"pnpm", "--config.registry", "other", "install"},
		{"pip", "download", "-iother", "pkg"},
		{"pip3", "install", "--extra-index-url", "other", "pkg"},
		{"uv", "sync", "--no-config"},
		{"uvx", "--index", "other", "pkg"},
		{"conda", "install", "--override-channels", "pkg"},
		{"mamba", "install", "-cother", "pkg"},
	} {
		err := checkManagedSources(args, nil, host)
		require.ErrorIs(t, err, errManagedSource)
		require.NotContains(t, err.Error(), "secret")
	}
	for _, variable := range []string{"https_proxy", "NO_PROXY", "NPM_CONFIG_PROXY", "PIP_PROXY", "npm_config_registry", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CONFIG_FILE", "UV_CONFIG_FILE", "UV_INDEX_CUSTOM_URL", "CONDARC", "NODE_OPTIONS", "YARN_RC_FILENAME"} {
		err := checkManagedSources([]string{"pip", "install", "demo"}, []string{variable + "=https://user:secret@other/"}, host)
		require.ErrorIs(t, err, errManagedSource, variable)
		require.NotContains(t, err.Error(), "secret")
	}
	require.NoError(t, checkManagedSources([]string{"npm", "install", "config"}, nil, host))
	env := managedRegistryEnv("pnpm", host, []string{"npm_config_registry=https://other/", "PATH=/bin"})
	require.Equal(t, []string{"PATH=/bin", "NPM_CONFIG_REGISTRY=https://tenant.pkg.example/npm/", "PNPM_CONFIG_REGISTRY=https://tenant.pkg.example/npm/"}, env)
	require.NoError(t, checkManagedSources([]string{"pnpm", "install", "demo@1.0.0"}, env, host))
}

func TestPackageShimsNeverReplaceFiles(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "npm")
	require.NoError(t, os.WriteFile(dest, []byte("existing manager"), 0600))
	require.Error(t, createPackageShims(dir, "other", []string{"npm"}))
	data, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.Equal(t, "existing manager", string(data))
}
