package pkgpolicy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPublicSources(t *testing.T) {
	lodash := Package{Ecosystem: EcosystemNPM, Name: "lodash"}
	scoped := Package{Ecosystem: EcosystemNPM, Name: "@Acme/tool"}
	requests := Package{Ecosystem: EcosystemPyPI, Name: "requests"}
	for _, tc := range []struct {
		name  string
		files map[string]string
		env   map[string]string
		pkg   Package
		want  bool
	}{
		{name: "npm default", pkg: lodash, want: true},
		{name: "npm public registry", files: map[string]string{"project/.npmrc": "registry=https://registry.npmjs.org/\n"}, pkg: lodash, want: true},
		{name: "npm private registry of the project", files: map[string]string{"project/.npmrc": "registry = https://npm.acme.test/\n"}, pkg: lodash},
		{name: "npm private registry of the user", files: map[string]string{"home/.npmrc": "registry=https://npm.acme.test/\n"}, pkg: lodash},
		{name: "npm registry from a variable", files: map[string]string{"project/.npmrc": "registry=${ACME}\n"}, pkg: lodash},
		{name: "npm registry of the environment", env: map[string]string{"npm_config_registry": "https://npm.acme.test"}, pkg: lodash},
		{name: "npm user file of the environment", files: map[string]string{"corp": "registry=https://npm.acme.test"}, env: map[string]string{"NPM_CONFIG_USERCONFIG": "corp"}, pkg: lodash},
		{name: "another scope has a registry", files: map[string]string{"project/.npmrc": "@acme:registry=https://npm.acme.test\n"}, pkg: lodash, want: true},
		{name: "the scope has a registry", files: map[string]string{"project/.npmrc": "@acme:registry=https://npm.acme.test\n"}, pkg: scoped},
		{name: "yarn 2 registry", files: map[string]string{"project/.yarnrc.yml": "npmRegistryServer: \"https://npm.acme.test\"\n"}, pkg: lodash},
		{name: "yarn 2 scopes", files: map[string]string{"project/.yarnrc.yml": "npmScopes:\n  acme:\n    npmAuthToken: x\n"}, pkg: lodash},
		{name: "yarn 1 registry", files: map[string]string{"project/.yarnrc": "registry \"https://npm.acme.test\"\n"}, pkg: lodash},
		{name: "bun scopes", files: map[string]string{"project/bunfig.toml": "[install.scopes]\nacme = \"https://npm.acme.test\"\n"}, pkg: lodash},
		{name: "pypi default", pkg: requests, want: true},
		{name: "pip index of the user", files: map[string]string{"home/.config/pip/pip.conf": "[global]\nindex-url = https://pypi.acme.test/simple\n"}, pkg: requests},
		{name: "pip index of the environment", env: map[string]string{"PIP_EXTRA_INDEX_URL": "https://pypi.acme.test/simple"}, pkg: requests},
		{name: "uv index of the environment", env: map[string]string{"UV_DEFAULT_INDEX": "https://pypi.acme.test/simple"}, pkg: requests},
		{name: "uv index of the project", files: map[string]string{"project/pyproject.toml": "[[tool.uv.index]]\nurl = \"https://pypi.acme.test/simple\"\n"}, pkg: requests},
		{name: "poetry source of the project", files: map[string]string{"project/pyproject.toml": "[[tool.poetry.source]]\nname = \"acme\"\n"}, pkg: requests},
		{name: "another ecosystem", pkg: Package{Ecosystem: EcosystemGo, Name: "example.org/x"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			t.Setenv("HOME", filepath.Join(dir, "home"))
			t.Setenv("USERPROFILE", filepath.Join(dir, "home"))
			t.Setenv("PATH", dir)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			for name, body := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o700))
				require.NoError(t, os.WriteFile(name, []byte(body), 0o600))
			}

			require.Equal(t, tc.want, PublicSources(filepath.Join(dir, "project"))(tc.pkg))
		})
	}
}
