package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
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

func TestPackageManagerInstallCoverage(t *testing.T) {
	cases := map[string]string{
		"npm": "install demo@1.2.3", "npx": "demo@1.2.3", "pnpm": "add demo@1.2.3", "pnpx": "demo@1.2.3",
		"yarn": "add demo@1.2.3", "bun": "add demo@1.2.3", "bunx": "demo@1.2.3", "deno": "add npm:demo@1.2.3", "volta": "install demo@1.2.3",
		"pip": "install demo==1.2.3", "pip3": "install demo==1.2.3", "uv": "pip install demo==1.2.3", "uvx": "demo@1.2.3", "pipx": "install demo==1.2.3",
		"poetry": "add demo@1.2.3", "pdm": "add demo==1.2.3", "pipenv": "install demo==1.2.3",
		"conda": "install demo==1.2.3", "mamba": "install demo==1.2.3", "micromamba": "install demo==1.2.3", "pixi": "add demo==1.2.3",
		"go": "mod download example.com/Demo@v1.2.3", "cargo": "install demo --version 1.2.3", "gem": "install demo -v 1.2.3", "bundle": "add demo --version 1.2.3",
		"bundler": "add demo --version 1.2.3", "ruby": "-S gem install demo -v 1.2.3",
		"python": "-m pip install demo==1.2.3", "python3": "-u -m pip install demo==1.2.3",
		"corepack": "npm install demo@1.2.3",
		"brew":     "install demo@1.2.3",
	}
	require.Len(t, cases, len(packageManagers))
	for manager, args := range cases {
		t.Run(manager, func(t *testing.T) {
			command := manager + " " + args
			require.NoError(t, checkManagedSources(strings.Fields(command), nil, "tenant.pkg.example"))
			for _, powershell := range []bool{false, true} {
				packages, install := pkgpolicy.InstallPackages(command, t.TempDir(), powershell)
				require.True(t, install, command)
				require.Len(t, packages, 1, command)
				p := packages[0]
				require.Equal(t, packageManagers[manager], p.Ecosystem)
				require.True(t, p.Ecosystem.Covered())
				require.Empty(t, p.Problem)
				if manager == "go" {
					require.Equal(t, "example.com/Demo", p.Name)
					require.Equal(t, "v1.2.3", p.Version)
				} else {
					require.Equal(t, "demo", p.Name)
					require.Equal(t, "1.2.3", p.Version)
				}
			}
		})
	}
}

func TestManagedGoRoutesDoNotDependOnGOENV(t *testing.T) {
	env, err := managedClientEnv("go", "tenant.pkg.example", nil)
	require.NoError(t, err)
	for _, setting := range []string{
		"GOPROXY=https://tenant.pkg.example/go/",
		"GOSUMDB=sum.golang.org https://tenant.pkg.example/go/sumdb/sum.golang.org",
		"GONOPROXY=none", "GONOSUMDB=none", "GOVCS=*:off", "GOAUTH=netrc", "GOTOOLCHAIN=local", "GOWORK=off",
	} {
		require.Contains(t, env, setting)
	}
}

func TestManagedClientEnvironment(t *testing.T) {
	const host = "tenant.pkg.example"
	dir, err := os.UserConfigDir()
	require.NoError(t, err)
	clients := filepath.Join(dir, "nullify", "pkgfirewall", "clients")
	for _, tc := range []struct{ name, key, file string }{
		{"go", "GOENV", "go/env"}, {"go", "NETRC", "go/netrc"}, {"cargo", "CARGO_HOME", "cargo"},
		{"gem", "GEMRC", "gem/gemrc"}, {"bundle", "BUNDLE_USER_CONFIG", "gem/config"},
		{"pipenv", "NETRC", "pypi/netrc"}, {"poetry", "NETRC", "pypi/netrc"}, {"pdm", "PDM_CONFIG_FILE", "pypi/pdm.toml"},
		{"pixi", "PIXI_HOME", "pixi"}, {"pixi", "RATTLER_AUTH_FILE", "pixi/auth.json"},
	} {
		env, err := managedClientEnv(tc.name, host, nil)
		require.NoError(t, err)
		require.Contains(t, env, tc.key+"="+filepath.Join(clients, tc.file))
		require.ErrorIs(t, checkManagedSources([]string{tc.name}, []string{tc.key + "=/tmp/other"}, host), errManagedSource)
	}

	for _, args := range [][]string{
		{"go", "env", "-w", "GOPROXY=direct"}, {"go", "get", "-modfile=other.mod", "example.org/pkg@v1.0.0"},
		{"cargo", "--config", "other", "fetch"}, {"bundle", "install", "--gemfile", "other"},
		{"gem", "install", "--norc", "demo"}, {"pdm", "-c", "other", "install"}, {"pipenv", "install", "--pypi-mirror=other"},
		{"poetry", "add", "demo", "--source", "other"}, {"pixi", "--manifest-path=other", "install"},
		{"deno", "run", "--unsafely-ignore-certificate-errors", "npm:demo@1.0.0"},
	} {
		require.ErrorIs(t, checkManagedSources(args, nil, host), errManagedSource, args)
	}
	for name, keys := range map[string][]string{
		"go":     {"GOPROXY", "GONOPROXY", "GOPRIVATE", "GOAUTH", "GOSUMDB", "GOINSECURE", "GOFLAGS"},
		"cargo":  {"CARGO_REGISTRIES_OTHER_INDEX", "CARGO_REGISTRY_DEFAULT", "CARGO_HTTP_PROXY"},
		"bundle": {"BUNDLE_MIRROR__RUBYGEMS__ORG", "BUNDLE_GEMFILE"},
		"gem":    {"RUBYGEMS_HOST", "GEMRC"}, "pixi": {"PIXI_HOME", "RATTLER_AUTH_FILE"},
		"pdm": {"PDM_PYPI_URL"}, "pipenv": {"PIPENV_PYPI_MIRROR"}, "poetry": {"POETRY_REPOSITORIES_OTHER_URL"},
	} {
		for _, key := range keys {
			require.ErrorIs(t, checkManagedSources([]string{name}, []string{key + "=other"}, host), errManagedSource, key)
		}
	}
}

func TestAuditedGatewayManagers(t *testing.T) {
	paths := map[string]string{"pip": "/machine/pip", "uv": "/machine/uv", "conda": "/machine/conda"}
	require.Equal(t, []string{""}, auditedGatewayManagers(pkgpolicy.EcosystemPyPI, paths))
	require.Equal(t, []string{""}, auditedGatewayManagers(pkgpolicy.EcosystemConda, paths))
	paths["pdm"] = "/machine/pdm"
	paths["poetry"] = "/machine/poetry"
	paths["pixi"] = "/machine/pixi"
	require.Equal(t, []string{"pdm", "poetry"}, auditedGatewayManagers(pkgpolicy.EcosystemPyPI, paths))
	require.Equal(t, []string{"pixi"}, auditedGatewayManagers(pkgpolicy.EcosystemConda, paths))
	paths["pipenv"] = "/machine/pipenv"
	require.Equal(t, []string{"pdm", "pipenv"}, auditedGatewayManagers(pkgpolicy.EcosystemPyPI, paths))
}
