package cmd

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

var (
	errManagedPackage = errors.New("managed package execution requires the system gateway and a trusted native manager. Ask IT to check packageGateway and packageManagerPaths")
	errManagedSource  = errors.New("managed packages must use the enrolled gateway. Remove registry, source or configuration overrides")
)

func packageShimArgs(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	name := filepath.Base(argv[0])
	if runtime.GOOS == "windows" {
		name = strings.TrimSuffix(strings.ToLower(name), ".exe")
	}
	if _, ok := packageManagers[name]; !ok {
		if additionalTool(name) {
			return append([]string{"tools", "run", "--", name}, argv[1:]...), true
		}
		return nil, false
	}
	return append([]string{"packages", "run", "--managed", "--", name}, argv[1:]...), true
}

func managedManagerPath(settings *managed.Settings, name string) (string, error) {
	if !settings.Present() || settings.RequiredGuardrails.PackageGateway == "" {
		return "", errManagedPackage
	}
	if _, ok := packageManagers[name]; !ok {
		return "", errManagedPackage
	}
	path := settings.RequiredGuardrails.PackageManagerPaths[name]
	if err := managed.VerifyPackageExecutable(path); err != nil {
		return "", errManagedPackage
	}
	return path, nil
}

func validateManagedRun(settings *managed.Settings, args []string, required bool, env []string) error {
	if !settings.Present() || settings.RequiredGuardrails.PackageGateway == "" {
		if required {
			return errManagedPackage
		}
		return nil
	}
	if len(args) == 0 {
		return errManagedPackage
	}
	if err := checkManagedSources(args, env, settings.RequiredGuardrails.PackageGateway); err != nil {
		return err
	}
	if !settings.RequiredGuardrails.ManagedTools {
		if _, err := managedManagerPath(settings, args[0]); err != nil {
			return err
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return errManagedSource
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return errManagedSource
	}
	return managed.CheckManagerSources(dir, home, string(launchEcosystem(args[0])), args[0], settings.RequiredGuardrails.PackageGateway)
}

func checkManagedSources(args, env []string, host string) error {
	if len(args) == 0 {
		return errManagedPackage
	}
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		key := strings.ToUpper(name)
		if managerOverride(args[0], key) {
			return errManagedSource
		}
		if value == "" {
			continue
		}
		switch key {
		case "NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "PNPM_CONFIG_REGISTRY", "BUN_CONFIG_REGISTRY":
			if strings.TrimSuffix(value, "/") != "https://"+host+"/npm" {
				return errManagedSource
			}
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NPM_CONFIG_PROXY", "NPM_CONFIG_HTTPS_PROXY", "PIP_PROXY", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY":
			return errManagedSource
		case "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONPATH", "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_TRUSTED_HOST", "PIP_NO_INDEX", "UV_CONFIG_FILE", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_NO_CONFIG", "UV_INSECURE_HOST", "CONDARC", "CONDA_CHANNELS", "CONDA_CHANNEL_ALIAS", "CONDA_DEFAULT_CHANNELS", "CONDA_CUSTOM_CHANNELS", "MAMBARC", "NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG", "YARN_RC_FILENAME", "BUN_CONFIG_FILE":
			return errManagedSource
		default:
			if strings.HasPrefix(key, "UV_INDEX_") || strings.HasPrefix(key, "NPM_CONFIG_") && strings.Contains(key, "REGISTRY") {
				return errManagedSource
			}
		}
	}
	for index, arg := range args[1:] {
		key, _, _ := strings.Cut(strings.ToLower(arg), "=")
		key = strings.ReplaceAll(key, "_", "-")
		if strings.Contains(arg, "://") || strings.HasPrefix(arg, "git@") || strings.Contains(key, ":registry") || strings.HasPrefix(key, "--config.") {
			return errManagedSource
		}
		switch key {
		case "config":
			if index == 0 {
				return errManagedSource
			}
		case "--manifest-path", "--gemfile", "--norc", "--source", "--no-source", "--sources", "--clear-sources", "--index-url", "--pypi-mirror", "--pip-args", "--ignore-certificate-errors", "--unsafely-ignore-certificate-errors", "--no-lock", "--lockfile", "--auth-file", "--git", "--path", "--root", "--config", "--registry", "--npm-registry-server", "--userconfig", "--user-config", "--globalconfig", "--global-config", "--config-file", "--no-config", "--no-rc", "--rc-file", "--use-yarnrc", "--project", "--directory", "--dir", "--cwd", "--prefix", "--index", "--default-index", "--extra-index-url", "--find-links", "--trusted-host", "--allow-insecure-host", "--isolated", "--no-index", "--channel", "--override-channels", "--channel-alias", "--proxy", "--https-proxy", "--insecure", "--no-strict-ssl":
			return errManagedSource
		}
		switch args[0] {
		case "go":
			if strings.HasPrefix(key, "-modfile") || (key == "-w" || key == "-u") && args[1] == "env" || strings.HasPrefix(arg, "-C") {
				return errManagedSource
			}
		case "gem", "bundle":
			if strings.HasPrefix(arg, "-s") || strings.HasPrefix(arg, "-g") || key == "sources" || key == "mirror" {
				return errManagedSource
			}
		case "pdm", "poetry", "deno":
			if strings.HasPrefix(arg, "-c") || strings.HasPrefix(arg, "-C") || strings.HasPrefix(arg, "-P") || key == "source" {
				return errManagedSource
			}
		case "cargo":
			if strings.HasPrefix(arg, "-Z") || strings.HasPrefix(arg, "-C") {
				return errManagedSource
			}
		}
		switch launchEcosystem(args[0]) {
		case pkgpolicy.EcosystemPyPI:
			if strings.HasPrefix(arg, "-i") || strings.HasPrefix(arg, "-f") {
				return errManagedSource
			}
		case pkgpolicy.EcosystemConda:
			if strings.HasPrefix(arg, "-c") {
				return errManagedSource
			}
		case pkgpolicy.EcosystemNPM:
			if strings.HasPrefix(arg, "-C") {
				return errManagedSource
			}
		}
	}
	return nil
}

func managerOverride(name, key string) bool {
	switch key {
	case "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
		return true
	}
	switch launchEcosystem(name) {
	case pkgpolicy.EcosystemGo:
		switch key {
		case "GOENV", "GOFLAGS", "GONOPROXY", "GOPROXY", "GOINSECURE", "GOPRIVATE", "GOSUMDB", "GONOSUMDB", "GOAUTH", "GOVCS", "NETRC", "GOWORK", "GOTOOLCHAIN", "GO111MODULE":
			return true
		}
	case pkgpolicy.EcosystemCargo:
		return strings.HasPrefix(key, "CARGO_") || key == "RUSTC_WRAPPER" || key == "RUSTC_WORKSPACE_WRAPPER"
	case pkgpolicy.EcosystemGem:
		return strings.HasPrefix(key, "BUNDLE_") || strings.HasPrefix(key, "RUBYGEMS_") || key == "GEMRC" || key == "GEM_HOST" || key == "RUBYOPT" || key == "RUBYLIB"
	case pkgpolicy.EcosystemPyPI:
		return strings.HasPrefix(key, "PDM_") || strings.HasPrefix(key, "POETRY_") || strings.HasPrefix(key, "PIPENV_") || key == "PIPX_DEFAULT_PYTHON" || key == "PIPX_DEFAULT_BACKEND" || key == "NETRC"
	case pkgpolicy.EcosystemConda:
		return strings.HasPrefix(key, "PIXI_") || strings.HasPrefix(key, "RATTLER_")
	case pkgpolicy.EcosystemNPM:
		return key == "DENO_AUTH_TOKENS" || key == "DENO_CERT" || key == "VOLTA_HOME" && name == "volta"
	}
	return false
}

func managedClientEnv(name, host string, env []string) ([]string, error) {
	config, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(config) {
		return nil, errManagedSource
	}
	clients := filepath.Join(config, "nullify", "pkgfirewall", "clients")
	if strings.ContainsRune(clients, os.PathListSeparator) {
		return nil, errManagedSource
	}
	path := func(key, group, file string) {
		env = append(env, key+"="+filepath.Join(clients, group, file))
	}
	switch name {
	case "go":
		path("GOENV", "go", "env")
		path("NETRC", "go", "netrc")
		proxy := "https://" + host + "/go/"
		env = append(env,
			"GOPROXY="+proxy, "GOSUMDB=sum.golang.org "+proxy+"sumdb/sum.golang.org",
			"GONOPROXY=none", "GONOSUMDB=none", "GOVCS=*:off",
			"GOAUTH=netrc", "GOWORK=off", "GOTOOLCHAIN=local",
		)
	case "cargo":
		path("CARGO_HOME", "cargo", "")
	case "gem", "bundle":
		path("GEMRC", "gem", "gemrc")
		path("BUNDLE_USER_CONFIG", "gem", "config")
	case "pipenv", "poetry":
		path("NETRC", "pypi", "netrc")
		if name == "pipenv" {
			env = append(env, "PIPENV_DONT_LOAD_ENV=1", "PIPENV_PYPI_MIRROR=https://"+host+"/pypi/simple/")
		}
	case "pdm":
		path("PDM_CONFIG_FILE", "pypi", "pdm.toml")
	case "pixi":
		path("PIXI_HOME", "pixi", "")
		path("RATTLER_AUTH_FILE", "pixi", "auth.json")
	}
	return managedRegistryEnv(name, host, env), nil
}

func managedRegistryEnv(name, host string, env []string) []string {
	if launchEcosystem(name) != pkgpolicy.EcosystemNPM || name == "bun" || name == "bunx" {
		return env
	}
	registry := "https://" + host + "/npm/"
	env = slices.DeleteFunc(env, func(entry string) bool {
		key, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(key) {
		case "NPM_CONFIG_REGISTRY", "YARN_REGISTRY", "YARN_NPM_REGISTRY_SERVER", "PNPM_CONFIG_REGISTRY":
			return true
		}
		return false
	})
	env = append(env, "NPM_CONFIG_REGISTRY="+registry)
	switch name {
	case "pnpm", "pnpx":
		env = append(env, "PNPM_CONFIG_REGISTRY="+registry)
	case "yarn":
		env = append(env, "YARN_REGISTRY="+registry, "YARN_NPM_REGISTRY_SERVER="+strings.TrimSuffix(registry, "/"))
	}
	return env
}

var packagesShimsCmd = &cobra.Command{
	Use:   "shims <new-directory>",
	Short: "Create machine-managed package launchers for the configured native executables",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if managedGateway() == "" {
			return errManagedPackage
		}
		dir := args[0]
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || managed.VerifyPackageDirectory(filepath.Dir(dir)) != nil {
			return usageError("choose a new absolute directory under a protected machine directory")
		}
		self, err := os.Executable()
		if err != nil || managed.VerifyPackageExecutable(self) != nil {
			return errManagedPackage
		}
		me, err := os.Stat(self)
		if err != nil {
			return err
		}
		paths := managedSettings.RequiredGuardrails.PackageManagerPaths
		if managedSettings.RequiredGuardrails.ManagedTools {
			manager, err := managedToolManager()
			if err != nil {
				return err
			}
			statuses, err := manager.List(cmd.Context(), "")
			if err != nil {
				return err
			}
			paths = map[string]string{}
			for _, status := range statuses {
				if !status.Selected {
					continue
				}
				if !status.Installed {
					return fmt.Errorf("install the selected %s version before creating launchers", status.Name)
				}
				paths[status.Name] = status.Path
			}
		}
		if len(paths) == 0 {
			return errManagedPackage
		}
		names := slices.Sorted(maps.Keys(paths))
		for _, name := range names {
			path := paths[name]
			if _, ok := packageManagers[name]; !ok && (!managedSettings.RequiredGuardrails.ManagedTools || !additionalTool(name)) {
				return errManagedPackage
			}
			if err := managed.VerifyPackageExecutable(path); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			info, err := os.Stat(path)
			if err != nil || os.SameFile(me, info) {
				return errManagedPackage
			}
		}
		if err := createPackageShims(dir, self, names); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Created %d launchers in %s. Put this directory first in the managed PATH.\n", len(names), dir)
		return nil
	},
}

func createPackageShims(dir, self string, names []string) error {
	if err := os.Mkdir(dir, 0755); err != nil {
		return fmt.Errorf("create new package shim directory: %w", err)
	}
	if err := managed.VerifyPackageDirectory(dir); err != nil {
		_ = os.Remove(dir)
		return err
	}
	var created []string
	for _, name := range names {
		link := os.Symlink
		if runtime.GOOS == "windows" {
			link = os.Link
			name += ".exe"
		}
		dest := filepath.Join(dir, name)
		if err := link(self, dest); err != nil {
			for _, file := range created {
				_ = os.Remove(file)
			}
			_ = os.Remove(dir)
			return fmt.Errorf("create package shim: %w", err)
		}
		created = append(created, dest)
	}
	return nil
}
