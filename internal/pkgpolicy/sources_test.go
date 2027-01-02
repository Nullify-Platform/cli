package pkgpolicy

import (
	"net/http"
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

func TestPrivateNamesStayPrivate(t *testing.T) {
	const private = "registry=https://npm.acme.test\n"
	tests := []struct {
		name    string
		command string
		files   map[string]string
		want    []string
	}{
		{name: "a public project asks the registry", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "corp-lib\n"}, want: []string{"/pypi/corp-lib/json"}},
		{name: "an index in the requirements file", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "--index-url https://pypi.acme.test/simple\ncorp-lib\n"}},
		{name: "an index in an included requirements file", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-r deps/base.txt\ncorp-lib\n", "deps/base.txt": "--index-url https://pypi.acme.test/simple\n"}},
		{name: "an index in a constraints file", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-c limits.txt\ncorp-lib\n", "limits.txt": "--extra-index-url=https://pypi.acme.test/simple\nother==1.0\n"}},
		{name: "a constraints file on the command line", command: "pip install corp-lib -c limits.txt"},
		{name: "a constraints file attached to its flag", command: "pip install -climits.txt corp-lib"},
		{name: "a constraint of another requirements file", command: "pip install -r requirements-a.txt -r requirements-b.txt", files: map[string]string{"requirements-a.txt": "-c limits.txt\n", "limits.txt": "corp-lib @ git+https://git.acme.test/corp-lib@abc\n", "requirements-b.txt": "corp-lib\n"}},
		{name: "a requirements file outside the folder", command: "pip install -r requirements.txt -r ../base.txt", files: map[string]string{"requirements.txt": "corp-lib\n"}},
		{name: "a named package with a file outside the folder", command: "pip install corp-lib -r ../base.txt"},
		{name: "a constraint before a file outside the folder", command: "pip install -r requirements.txt -r ../base.txt", files: map[string]string{"requirements.txt": "-c limits.txt\ncorp-lib\n", "limits.txt": "corp-lib @ git+https://git.acme.test/corp-lib@abc\n"}},
		{name: "a constraint that is a range", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-c limits.txt\ncorp-lib\n", "limits.txt": "corp_lib<2\n"}},
		{name: "a constraints file that is missing", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-c limits.txt\ncorp-lib\n"}},
		{name: "a file that is a constraints file first", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-c base.txt\n-r base.txt\n", "base.txt": "corp-lib\n"}},
		{name: "an included requirements file that is missing", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-r base.txt\ncorp-lib\n"}},
		{name: "included requirements files are checked too", command: "pip install -r requirements.txt", files: map[string]string{"requirements.txt": "-r deps/base.txt\n", "deps/base.txt": "-r ../requirements.txt\ncorp-lib\n"}, want: []string{"/pypi/corp-lib/json"}},
		{name: "a source in the Pipfile", command: "pipenv install", files: map[string]string{"Pipfile": "[[source]]\nurl = \"https://pypi.acme.test/simple\"\nname = \"acme\"\n\n[packages]\ncorp-lib = \"*\"\n"}},
		{name: "a registry of another folder", command: "npm --prefix web install", files: map[string]string{"web/package.json": `{"dependencies":{"corp-lib":"*"}}`, "web/.npmrc": private}},
		{name: "a named package in another folder", command: "npm --prefix web install corp-lib", files: map[string]string{"web/.npmrc": private}},
		{name: "a folder in the short form", command: "npm -C web install corp-lib", files: map[string]string{"web/.npmrc": private}},
		{name: "a folder that is not known", command: "npm --prefix $DIR install corp-lib"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			t.Setenv("HOME", filepath.Join(dir, "home"))
			t.Setenv("USERPROFILE", filepath.Join(dir, "home"))
			t.Setenv("PATH", dir)
			for name, body := range tt.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o700))
				require.NoError(t, os.WriteFile(name, []byte(body), 0o600))
			}
			transport := &recordedPaths{}
			checker := NewChecker(Config{Public: CommandSources(tt.command, dir), RegistryClient: &http.Client{Transport: transport},
				Explainer: APIExplainer{}})
			pkgs, ok := InstallPackages(tt.command, dir, false)
			require.True(t, ok)

			checker.CheckManager(t.Context(), pkgs, "npm")

			require.Equal(t, tt.want, transport.paths)
		})
	}
}

// recordedPaths is a registry that has no package and records what it was asked.
type recordedPaths struct{ paths []string }

func (r *recordedPaths) RoundTrip(req *http.Request) (*http.Response, error) {
	r.paths = append(r.paths, req.URL.Path)
	return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Request: req}, nil
}
