package managed

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// gatewayEnv routes every package manager through the gateway with environment variables.
var gatewayEnv = map[string]string{
	"NPM_CONFIG_REGISTRY":      "https://pkg.acme.nullify.ai/npm/",
	"YARN_NPM_REGISTRY_SERVER": "https://pkg.acme.nullify.ai/npm/",
	"PIP_INDEX_URL":            "https://pkg.acme.nullify.ai/pypi/simple",
	"UV_DEFAULT_INDEX":         "https://pkg.acme.nullify.ai/pypi/simple",
	"CONDA_CHANNELS":           "https://pkg.acme.nullify.ai/conda/conda-forge",
}

// cursorHooks is the Cursor enterprise hooks.json of the managed devices kit.
var cursorHooks = readKit("cursor-hooks.json")

func readKit(name string) string {
	data, err := os.ReadFile(filepath.Join("testdata", "kit", name))
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestAudit(t *testing.T) {
	settings, err := build(readFixtures(t, []string{"base.json"}))
	require.NoError(t, err)
	settings.RequiredIntegrations = []string{"cursor", "vscode"}

	tests := []struct {
		name       string
		settings   *Settings
		loadErr    error
		env        map[string]string
		files      map[string]string
		gatewayErr error
		hooks      map[string]string
		want       map[string]Status
		present    bool
		compliant  bool
	}{
		{name: "no managed settings", settings: &Settings{}, want: map[string]Status{"Managed settings": StatusMissing}},
		{name: "managed settings that do not parse", loadErr: &FileError{Path: "/etc/nullify/managed-settings.json", Err: ErrInvalid},
			want: map[string]Status{"Managed settings": StatusMissing}},
		{name: "every check passes", settings: settings, env: gatewayEnv, present: true, compliant: true,
			files: map[string]string{
				"cursor/hooks.json": cursorHooks,
				".vscode/extensions/nullify.nullify-vscode-1.2.0/package.json": `{}`,
			},
			hooks: map[string]string{"pre-commit": "installed"},
			want: map[string]Status{"Managed settings": StatusOK, "CLI version": StatusOK, "Package managers": StatusOK,
				"Device helper": StatusWarning, "Git hooks": StatusOK, "Integration cursor": StatusOK, "Integration vscode": StatusOK}},
		{name: "a user pip.conf that goes to the public index, a missing hook and a missing extension drift",
			settings: settings, env: map[string]string{"NPM_CONFIG_REGISTRY": gatewayEnv["NPM_CONFIG_REGISTRY"],
				"YARN_NPM_REGISTRY_SERVER": gatewayEnv["YARN_NPM_REGISTRY_SERVER"], "UV_DEFAULT_INDEX": gatewayEnv["UV_DEFAULT_INDEX"],
				"CONDA_CHANNELS": gatewayEnv["CONDA_CHANNELS"]},
			files: map[string]string{
				".pip/pip.conf":     "[global]\nindex-url = https://pypi.org/simple\n",
				"cursor/hooks.json": cursorHooks,
			},
			hooks:   map[string]string{"pre-commit": "not installed"},
			present: true,
			want: map[string]Status{"Managed settings": StatusOK, "CLI version": StatusOK, "Package managers": StatusDrift,
				"Device helper": StatusWarning, "Git hooks": StatusDrift, "Integration cursor": StatusOK, "Integration vscode": StatusDrift}},
		{name: "a gateway that cannot be confirmed is unknown", settings: settings, env: gatewayEnv,
			gatewayErr: errors.New("HTTP 403"), present: true,
			files: map[string]string{
				"cursor/hooks.json": cursorHooks,
				".vscode/extensions/nullify.nullify-vscode-1.2.0/package.json": `{}`,
			},
			hooks: map[string]string{"pre-commit": "installed"},
			want: map[string]Status{"Managed settings": StatusOK, "CLI version": StatusOK, "Package managers": StatusUnknown,
				"Device helper": StatusWarning, "Git hooks": StatusOK, "Integration cursor": StatusOK, "Integration vscode": StatusOK}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home, cwd := t.TempDir(), t.TempDir()
			for p, content := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(home, p)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(home, p), []byte(content), 0o644))
			}
			env := func(k string) string { return tt.env[k] }
			paths := DefaultPackagePaths("linux", home, cwd, env)
			paths.Files = withoutSystemFiles(paths.Files)

			report := Audit(context.Background(), AuditConfig{
				Settings: tt.settings, LoadErr: tt.loadErr, Env: env,
				Version:  Check{Name: "CLI version", Status: StatusOK},
				Packages: paths,
				Integrations: IntegrationPaths{CursorPermissions: filepath.Join(home, ".cursor", "permissions.json"),
					CursorHooks: filepath.Join(home, "cursor", "hooks.json"), VSCodeExtensions: []string{filepath.Join(home, ".vscode", "extensions")}},
				GatewayHost: func(context.Context) (string, error) { return "pkg.acme.nullify.ai", tt.gatewayErr },
				LookPath:    func(string) (string, error) { return "", exec.ErrNotFound },
				GitHooks: func(context.Context, []string) (map[string]string, bool, error) {
					return tt.hooks, true, nil
				},
			})

			got := map[string]Status{}
			for _, c := range report.Checks {
				got[c.Name] = c.Status
			}
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.present, report.Present)
			require.Equal(t, tt.compliant, report.Compliant())
		})
	}
}

// withoutSystemFiles keeps the files under the test folders, so the package settings of the machine that runs the
// test do not change the result.
func withoutSystemFiles(files []ConfigFile) []ConfigFile {
	var out []ConfigFile
	for _, f := range files {
		if f.Scope != ScopeGlobal {
			out = append(out, f)
		}
	}
	return out
}

func TestReadRegistries(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		return path
	}
	npmrc := write("npmrc", "; comment\nregistry=https://pkg.acme.nullify.ai/npm/\n@acme:registry=https://npm.acme.dev/\n//npm.acme.dev/:_authToken=x\n")
	yarnrc := write("yarnrc", "registry \"https://registry.yarnpkg.com\"\n")
	yarnYML := write("yarnrc.yml", "npmRegistryServer: \"https://pkg.acme.nullify.ai/npm/\"\n")
	pip := write("pip.conf", "[global]\nindex-url = https://pkg.acme.nullify.ai/pypi/simple\nextra-index-url =\n    https://pypi.org/simple\n    https://download.pytorch.org/whl\n")
	uv := write("uv.toml", "index-url = \"https://pkg.acme.nullify.ai/pypi/simple\"\n[[index]]\nname = \"torch\"\nurl = \"https://download.pytorch.org/whl\"\n")
	condarc := write("condarc", "channel_alias: https://pkg.acme.nullify.ai/conda\nchannels:\n  - conda-forge\n  - https://pkg.acme.nullify.ai/conda/main\n")

	got, err := ReadRegistries(PackagePaths{Files: []ConfigFile{
		{Manager: ManagerNPM, Scope: ScopeUser, Path: npmrc},
		{Manager: ManagerYarn, Scope: ScopeUser, Path: yarnrc},
		{Manager: ManagerYarn, Scope: ScopeProject, Path: yarnYML},
		{Manager: ManagerPip, Scope: ScopeGlobal, Path: pip},
		{Manager: ManagerUV, Scope: ScopeUser, Path: uv},
		{Manager: ManagerConda, Scope: ScopeUser, Path: condarc},
		{Manager: ManagerConda, Scope: ScopeUser, Path: filepath.Join(dir, "missing")},
	}}, func(k string) string {
		return map[string]string{"PIP_INDEX_URL": "https://pypi.org/simple"}[k]
	})

	require.NoError(t, err)
	require.Equal(t, []Registry{
		{Manager: ManagerNPM, Source: npmrc, Scope: ScopeUser, URL: "https://pkg.acme.nullify.ai/npm/"},
		{Manager: ManagerNPM, Source: npmrc, Scope: ScopeUser, URL: "https://npm.acme.dev/", Extra: true},
		{Manager: ManagerYarn, Source: yarnrc, Scope: ScopeUser, URL: "https://registry.yarnpkg.com"},
		{Manager: ManagerYarn, Source: yarnYML, Scope: ScopeProject, URL: "https://pkg.acme.nullify.ai/npm/"},
		{Manager: ManagerPip, Source: pip, Scope: ScopeGlobal, URL: "https://pkg.acme.nullify.ai/pypi/simple"},
		{Manager: ManagerPip, Source: pip, Scope: ScopeGlobal, URL: "https://pypi.org/simple", Extra: true},
		{Manager: ManagerPip, Source: pip, Scope: ScopeGlobal, URL: "https://download.pytorch.org/whl", Extra: true},
		{Manager: ManagerUV, Source: uv, Scope: ScopeUser, URL: "https://pkg.acme.nullify.ai/pypi/simple"},
		{Manager: ManagerUV, Source: uv, Scope: ScopeUser, URL: "https://download.pytorch.org/whl"},
		{Manager: ManagerConda, Source: condarc, Scope: ScopeUser, URL: "https://pkg.acme.nullify.ai/conda/conda-forge"},
		{Manager: ManagerConda, Source: condarc, Scope: ScopeUser, URL: "https://pkg.acme.nullify.ai/conda/main"},
		{Manager: ManagerPip, Source: "PIP_INDEX_URL", Scope: ScopeEnv, URL: "https://pypi.org/simple"},
	}, got)

	used, shadowed := Effective(got, ManagerYarn)
	require.Equal(t, "https://pkg.acme.nullify.ai/npm/", used[0].URL)
	require.Equal(t, []Registry{{Manager: ManagerYarn, Source: yarnrc, Scope: ScopeUser, URL: "https://registry.yarnpkg.com"}}, shadowed)
	used, _ = Effective(got, ManagerPip)
	require.Equal(t, "PIP_INDEX_URL", used[0].Source)
}

func TestReadRegistriesRedactsCredentials(t *testing.T) {
	token := "pypi-AgEIcHlwaS5vcmcCJGE4ZjU"
	tests := []struct {
		name    string
		manager string
		file    string
		env     map[string]string
		want    []string
	}{
		{name: "user and token in an environment variable", manager: ManagerPip,
			env:  map[string]string{"PIP_INDEX_URL": "https://__token__:" + token + "@pkgs.example/simple"},
			want: []string{"https://pkgs.example/simple"}},
		{name: "user and password in an npmrc", manager: ManagerNPM, file: "registry=https://ci:" + token + "@npm.example/\n",
			want: []string{"https://npm.example/"}},
		{name: "token in the query of an extra index", manager: ManagerPip,
			file: "[global]\nextra-index-url = https://pkgs.example/simple?token=" + token + "&" + token + "\n",
			want: []string{"https://pkgs.example/simple?token=REDACTED&REDACTED"}},
		{name: "named uv index with a user and token", manager: ManagerUV,
			env:  map[string]string{"UV_INDEX": "internal=https://u:" + token + "@uv.example/simple"},
			want: []string{"https://uv.example/simple"}},
		{name: "conda channel with a token path", manager: ManagerConda,
			file: "channels:\n  - https://conda.example/t/" + token + "/main\n",
			want: []string{"https://conda.example/t/REDACTED/main"}},
		{name: "conda channel alias with a user and token", manager: ManagerConda,
			file: "channel_alias: https://u:" + token + "@conda.example\nchannels:\n  - conda-forge\n",
			want: []string{"https://conda.example/conda-forge"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config")
			require.NoError(t, os.WriteFile(path, []byte(tt.file), 0o644))

			got, err := ReadRegistries(PackagePaths{Files: []ConfigFile{{Manager: tt.manager, Scope: ScopeUser, Path: path}}},
				func(k string) string { return tt.env[k] })

			require.ErrorIs(t, err, nil)
			var urls []string
			for _, r := range got {
				urls = append(urls, r.URL)
			}
			require.Equal(t, tt.want, urls)
		})
	}
}

func TestEffectiveCondaChannels(t *testing.T) {
	registries := []Registry{
		{Manager: ManagerConda, Source: "/etc/conda/.condarc", Scope: ScopeGlobal, URL: "https://pkg.acme.nullify.ai/conda/main"},
		{Manager: ManagerConda, Source: "~/.condarc", Scope: ScopeUser, URL: "https://conda.anaconda.org/conda-forge"},
		{Manager: ManagerConda, Source: "~/.condarc", Scope: ScopeUser, URL: "https://conda.anaconda.org/bioconda"},
	}

	used, shadowed := Effective(registries, ManagerConda)

	require.Equal(t, registries[1:], used)
	require.Equal(t, registries[:1], shadowed)
}

func TestAuditIntegrations(t *testing.T) {
	tests := []struct {
		name              string
		target            string
		files             map[string]string
		wantStatus        Status
		wantItems         []string
		hostedUnavailable bool
	}{
		{name: "claude code missing Git hook", target: "claude-code",
			files: map[string]string{"claude/managed-settings.d/50-nullify.json": strings.ReplaceAll(readKit("claude-code-50-nullify.json"), "git check-hook", "version"),
				"claude/managed-mcp.json": readKit("claude-code-managed-mcp.json")},
			wantStatus: StatusDrift},
		{name: "codex missing Git hook", target: "codex",
			files:      map[string]string{"codex/requirements.toml": strings.ReplaceAll(readKit("codex-requirements.toml"), "git check-hook", "version")},
			wantStatus: StatusDrift},
		{name: "cursor missing Git hook", target: "cursor",
			files:      map[string]string{"cursor/hooks.json": strings.ReplaceAll(readKit("cursor-hooks.json"), "git check-hook", "version")},
			wantStatus: StatusDrift},
		{name: "claude code with the kit's drop-in and MCP file", target: "claude-code",
			files: map[string]string{"claude/managed-settings.d/50-nullify.json": readKit("claude-code-50-nullify.json"),
				"claude/managed-mcp.json": readKit("claude-code-managed-mcp.json")},
			wantStatus: StatusOK},
		{name: "claude code default fallback", target: "claude-code",
			files:             map[string]string{"claude/managed-settings.d/50-nullify.json": readKit("claude-code-50-nullify.json")},
			hostedUnavailable: true, wantStatus: StatusWarning},
		{name: "claude code missing MCP with hosted service available", target: "claude-code",
			files:      map[string]string{"claude/managed-settings.d/50-nullify.json": readKit("claude-code-50-nullify.json")},
			wantStatus: StatusDrift},
		{name: "claude code missing hooks during hosted outage", target: "claude-code",
			hostedUnavailable: true, wantStatus: StatusDrift},
		{name: "claude code without the package check hook", target: "claude-code",
			files:      map[string]string{"claude/managed-mcp.json": readKit("claude-code-managed-mcp.json")},
			wantStatus: StatusDrift},
		{name: "codex with the kit's requirements and no MCP entry", target: "codex",
			files:      map[string]string{"codex/requirements.toml": readKit("codex-requirements.toml")},
			wantStatus: StatusOK, wantItems: []string{"info: Codex requirements do not name the Nullify MCP server (optional)"}},
		{name: "codex with only an MCP entry", target: "codex",
			files:      map[string]string{"codex/requirements.toml": "[mcp_servers.nullify.identity]\ncommand = { executable = \"/opt/nullify/bin/nullify\" }\n"},
			wantStatus: StatusDrift, wantItems: []string{"info: Codex requirements allow the Nullify MCP server"}},
		{name: "codex with no requirements", target: "codex", wantStatus: StatusDrift,
			wantItems: []string{"info: Codex requirements do not name the Nullify MCP server (optional)"}},
		{name: "cursor with the kit's hooks and no permissions file", target: "cursor",
			files: map[string]string{"cursor/hooks.json": readKit("cursor-hooks.json")}, wantStatus: StatusOK},
		{name: "cursor with only a permissions file", target: "cursor",
			files:      map[string]string{"home/.cursor/permissions.json": `{"mcpAllowlist":["nullify:*"]}`},
			wantStatus: StatusDrift},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for p, content := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(root, p), []byte(content), 0o644))
			}
			paths := IntegrationPaths{
				ClaudeDir:         filepath.Join(root, "claude"),
				CodexRequirements: filepath.Join(root, "codex", "requirements.toml"),
				CursorHooks:       filepath.Join(root, "cursor", "hooks.json"),
				CursorPermissions: filepath.Join(root, "home", ".cursor", "permissions.json"),
			}

			got := auditIntegration(context.Background(), AuditConfig{Integrations: paths}, tt.target, tt.hostedUnavailable)

			require.Equal(t, tt.wantStatus, got.Status, got.Detail)
			require.Subset(t, got.Items, tt.wantItems)
		})
	}
}

func TestAuditHostedMCP(t *testing.T) {
	tests := []struct {
		name string
		url  string
		note string
		want Check
	}{
		{name: "the hosted server answers", url: "https://api.nullify.ai/mcp",
			want: Check{Name: "Nullify MCP server", Status: StatusOK, Detail: "The hosted Nullify MCP server answers at https://api.nullify.ai/mcp."}},
		{name: "the local server is a warning, not drift",
			note: "Nullify checked the hosted MCP server at https://api.nullify.ai/mcp: HTTP 404. The MCP server is the local server, 'nullify mcp serve'.",
			want: Check{Name: "Nullify MCP server", Status: StatusWarning,
				Detail: "Nullify checked the hosted MCP server at https://api.nullify.ai/mcp: HTTP 404. The MCP server is the local server, 'nullify mcp serve'."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := auditHostedMCP(context.Background(), AuditConfig{HostedMCP: func(context.Context) (string, string) { return tt.url, tt.note }})

			require.Equal(t, tt.want, got)
		})
	}
}

func TestAuditPinnedPackages(t *testing.T) {
	const gateway = "tenant.pkg.example"
	guard := Guardrails{PackagePolicy: true, PackageGateway: gateway, PackageManagerPaths: map[string]string{
		"npm": "npm-cli", "npx": "npx-cli", "pip": "pip",
	}}
	cfg := AuditConfig{
		Settings: &Settings{Files: []string{"machine.json"}, RequiredGuardrails: guard},
		Version:  Check{Name: "CLI version", Status: StatusOK},
		LookPath: func(string) (string, error) { t.Fatal("must not search PATH for the machine helper"); return "", nil },
		GatewayHost: func(context.Context) (string, error) {
			t.Fatal("must not use a personal sign-in for the system gateway")
			return "", nil
		},
	}
	var managers, probes []string
	cfg.PackageRoute = func(s *Settings, name string) (string, error) {
		require.Equal(t, gateway, s.RequiredGuardrails.PackageGateway)
		managers = append(managers, name)
		if name == "pip" {
			return "pypi", nil
		}
		return "npm", nil
	}
	cfg.PackageGate = func(_ context.Context, host, eco string) error {
		require.Equal(t, gateway, host)
		probes = append(probes, eco)
		return nil
	}

	good := Audit(t.Context(), cfg)
	require.True(t, good.Compliant())
	require.Equal(t, []string{"npm", "npx", "pip"}, managers)
	require.Equal(t, []string{"npm", "pypi"}, probes)

	broken := cfg
	broken.PackageRoute = func(_ *Settings, name string) (string, error) {
		if name == "pip" {
			return "pypi", errors.New("private path")
		}
		return "npm", nil
	}
	broken.PackageGate = func(_ context.Context, _, eco string) error {
		if eco == "npm" {
			return errors.New("private token")
		}
		return nil
	}
	failed := Audit(t.Context(), broken)
	require.False(t, failed.Compliant())
	require.Len(t, failed.Checks, 4)
	require.Equal(t, StatusDrift, failed.Checks[2].Status)
	require.Equal(t, []string{"pip"}, failed.Checks[2].Items)
	require.Equal(t, StatusUnknown, failed.Checks[3].Status)
	require.Equal(t, []string{"npm"}, failed.Checks[3].Items)
	require.NotContains(t, failed.Checks[2].Detail, "private")
	require.NotContains(t, failed.Checks[3].Detail, "private")

	missing := cfg
	missing.PackageGate = nil
	require.False(t, Audit(t.Context(), missing).Compliant())
	missing = cfg
	missing.PackageRoute = nil
	require.False(t, Audit(t.Context(), missing).Compliant())

	cfg.Settings.RequiredGuardrails.PackageManagerPaths = nil
	probes = nil
	unpinned := Audit(t.Context(), cfg)
	require.Equal(t, StatusWarning, unpinned.Checks[2].Status)
	require.Equal(t, []string{"npm"}, probes)
}
