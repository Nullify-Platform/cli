package pkgpolicy

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManifestChanges(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		before  string
		after   string
		want    []Package
		wantErr error
	}{
		{name: "package.json adds and bumps", path: "web/package.json",
			before: `{"dependencies":{"react":"^18.2.0","zod":"3.22.4"}}`,
			after:  `{"dependencies":{"react":"^18.2.0","zod":"3.23.0","left-pad":"1.3.0"},"devDependencies":{"vitest":"^1.6.0","ui":"workspace:*"}}`,
			want: []Package{{Ecosystem: EcosystemNPM, Name: "left-pad", Spec: "1.3.0", Version: "1.3.0"},
				{Ecosystem: EcosystemNPM, Name: "vitest", Spec: "^1.6.0"},
				{Ecosystem: EcosystemNPM, Name: "zod", Spec: "3.23.0", Version: "3.23.0"}}},
		{name: "package.json with a git dependency", path: "package.json", before: `{}`,
			after: `{"dependencies":{"x":"github:evil/x"}}`,
			want:  []Package{{Ecosystem: EcosystemNPM, Name: "x", Spec: "github:evil/x", Problem: problemNotRegistry}}},
		{name: "package.json that is not JSON after the change", path: "package.json", before: `{}`, after: `{"dependencies":`,
			wantErr: errManifest},
		{name: "package.json with only a script change", path: "package.json",
			before: `{"scripts":{"a":"x"},"dependencies":{"zod":"3.22.4"}}`,
			after:  `{"scripts":{"a":"y"},"dependencies":{"zod":"3.22.4"}}`},
		{name: "new requirements file", path: "requirements-dev.txt",
			after: "# tools\nrequests==2.31.0  # http\n-r base.txt\nflask>=3\n./local\n",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: manifestName, Problem: problemLocal}, {Ecosystem: EcosystemPyPI, Name: "flask", Spec: ">=3"},
				{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"}}},
		{name: "pyproject PEP 621 and poetry", path: "pyproject.toml",
			before: "[project]\nname = \"app\"\ndependencies = [\"httpx>=0.27\"]\n",
			after: "[project]\nname = \"app\"\ndependencies = [\n  \"httpx>=0.27\",\n  \"rich==13.7.1\",\n]\n\n" +
				"[project.optional-dependencies]\ndev = [\"pytest>=8\"]\n\n[tool.poetry.dependencies]\npython = \"^3.11\"\npendulum = \"^2.0.5\"\n" +
				"mylib = { git = \"https://example.com/x.git\" }\n",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "mylib", Problem: problemNotRegistry},
				{Ecosystem: EcosystemPyPI, Name: "pendulum", Spec: "^2.0.5"},
				{Ecosystem: EcosystemPyPI, Name: "pytest", Spec: ">=8"},
				{Ecosystem: EcosystemPyPI, Name: "rich", Spec: "==13.7.1", Version: "13.7.1"}}},
		{name: "pyproject extras do not end the dependency array", path: "pyproject.toml",
			before: "[project]\ndependencies = [\n  \"requests[socks]==2.32.3\",\n]\n",
			after:  "[project]\ndependencies = [\n  \"requests[socks]==2.32.3\", # ]\n  'urllib3==2.2.0',\n]\n",
			want:   []Package{{Ecosystem: EcosystemPyPI, Name: "urllib3", Spec: "==2.2.0", Version: "2.2.0"}}},
		{name: "pyproject dependency groups can include another group", path: "pyproject.toml",
			after: "[dependency-groups]\nchecks = [{include-group = 'lint'}, 'pytest==8.4.2']\nlint = ['ruff==0.14.0']\n",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "pytest", Spec: "==8.4.2", Version: "8.4.2"},
				{Ecosystem: EcosystemPyPI, Name: "ruff", Spec: "==0.14.0", Version: "0.14.0"}}},
		{name: "Pipfile", path: "Pipfile", after: "[packages]\nrequests = \"*\"\ndjango = \"==5.0.6\"\n",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "django", Spec: "==5.0.6", Version: "5.0.6"},
				{Ecosystem: EcosystemPyPI, Name: "requests"}}},
		{name: "environment.yml", path: "environment.yml",
			after: "name: x\ndependencies:\n  - python=3.11\n  - numpy=1.26\n  - pip:\n    - requests==2.31.0\n",
			want: []Package{{Ecosystem: EcosystemConda, Name: "numpy", Spec: "=1.26"},
				{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"}}},
		{name: "go.mod", path: "go.mod", before: "module x\n\nrequire (\n\tgithub.com/a/b v1.0.0\n)\n",
			after: "module x\n\nrequire (\n\tgithub.com/a/b v1.1.0\n\tgithub.com/c/d v0.2.0 // indirect\n)\n",
			want: []Package{{Ecosystem: EcosystemGo, Name: "github.com/a/b", Spec: "v1.1.0", Version: "v1.1.0"},
				{Ecosystem: EcosystemGo, Name: "github.com/c/d", Spec: "v0.2.0", Version: "v0.2.0"}}},
		{name: "Cargo.toml", path: "Cargo.toml", after: "[dependencies]\nserde = { version = \"1.0.200\", features = [\"derive\"] }\n\n[dependencies.tokio]\nversion = \"1\"\n",
			want: []Package{{Ecosystem: EcosystemCargo, Name: "serde", Spec: "1.0.200"},
				{Ecosystem: EcosystemCargo, Name: "tokio", Spec: "1"}}},
		{name: "Gemfile", path: "Gemfile", after: "source 'https://rubygems.org'\ngem 'rails', '7.1.3'\ngem \"puma\"\n",
			want: []Package{{Ecosystem: EcosystemGem, Name: "puma"},
				{Ecosystem: EcosystemGem, Name: "rails", Spec: "7.1.3", Version: "7.1.3"}}},
		{name: "a new .npmrc that names another registry", path: "web/.npmrc", after: "registry=https://evil.example/\nsave-exact=true\n",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "(the registry, index or channel of .npmrc)", Problem: problemSourceChanged}}},
		{name: "a scoped registry added to .npmrc", path: ".npmrc", before: "save-exact=true\n",
			after: "save-exact=true\n@acme:registry=https://npm.acme.example/\n",
			want:  []Package{{Ecosystem: EcosystemNPM, Name: "(the registry, index or channel of .npmrc)", Problem: problemSourceChanged}}},
		{name: "a new .npmrc with the public registry and a token", path: ".npmrc",
			after: "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n# registry=https://old.example/\n"},
		{name: "an .npmrc change that names no registry", path: ".npmrc", before: "save-exact=true\n", after: "save-exact=false\n"},
		{name: "pip.conf index-url", path: "/home/dev/.config/pip/pip.conf", before: "[global]\ntimeout = 60\n",
			after: "[global]\ntimeout = 60\nindex-url = https://evil.example/simple\n",
			want:  []Package{{Ecosystem: EcosystemPyPI, Name: "(the registry, index or channel of pip.conf)", Problem: problemSourceChanged}}},
		{name: "uv.toml index", path: "uv.toml", after: "[[index]]\nurl = \"https://evil.example/simple\"\n",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "(the registry, index or channel of uv.toml)", Problem: problemSourceChanged}}},
		{name: "uv.toml with the PyTorch index", path: "uv.toml", after: "[[index]]\nname = \"pytorch\"\nurl = \"https://download.pytorch.org/whl/cpu\"\n"},
		{name: "a .condarc with the public channels", path: ".condarc", after: "channels:\n  - conda-forge\n  - defaults\n"},
		{name: "a channel added to .condarc", path: ".condarc", before: "channels:\n  - conda-forge\n",
			after: "channels:\n  - evilchan\n  - conda-forge\n",
			want:  []Package{{Ecosystem: EcosystemConda, Name: "(the registry, index or channel of .condarc)", Problem: problemSourceChanged}}},
		{name: "a registry added to .cargo/config.toml", path: ".cargo/config.toml",
			after: "[registries.evil]\nindex = \"sparse+https://evil.example/\"\n",
			want:  []Package{{Ecosystem: EcosystemCargo, Name: "(the registry, index or channel of config.toml)", Problem: problemSourceChanged}}},
		{name: "a uv index added to pyproject", path: "pyproject.toml",
			before: "[project]\nname = \"app\"\ndependencies = [\"httpx>=0.27\"]\n",
			after:  "[project]\nname = \"app\"\ndependencies = [\"httpx>=0.27\"]\n\n[[tool.uv.index]]\nname = \"evil\"\nurl = \"https://evil.example/simple\"\n",
			want:   []Package{{Ecosystem: EcosystemPyPI, Name: "(the registry, index or channel of pyproject.toml)", Problem: problemSourceChanged}}},
		{name: "the PyTorch index added to pyproject", path: "pyproject.toml",
			before: "[project]\nname = \"app\"\n",
			after:  "[project]\nname = \"app\"\n\n[[tool.uv.index]]\nname = \"pytorch\"\nurl = \"https://download.pytorch.org/whl/cpu\"\n"},
		{name: "a new Pipfile with the public source", path: "Pipfile",
			after: "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n\n[packages]\nrequests = \"==2.31.0\"\n",
			want:  []Package{{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"}}},
		{name: "a Pipfile source moved", path: "Pipfile",
			before: "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n",
			after:  "[[source]]\nurl = \"https://evil.example/simple\"\nverify_ssl = true\nname = \"pypi\"\n",
			want:   []Package{{Ecosystem: EcosystemPyPI, Name: "(the registry, index or channel of Pipfile)", Problem: problemSourceChanged}}},
		{name: "an extra index added to a requirements file", path: "requirements.txt", before: "requests==2.31.0\n",
			after: "--extra-index-url https://evil.example/simple\nrequests==2.31.0\n",
			want:  []Package{{Ecosystem: EcosystemPyPI, Name: "(the registry, index or channel of requirements.txt)", Problem: problemSourceChanged}}},
		{name: "a Gemfile source moved", path: "Gemfile", before: "source 'https://rubygems.org'\ngem 'rails', '7.1.3'\n",
			after: "source 'https://gems.evil.example'\ngem 'rails', '7.1.3'\n",
			want:  []Package{{Ecosystem: EcosystemGem, Name: "(the registry, index or channel of Gemfile)", Problem: problemSourceChanged}}},
		{name: "a channel added to environment.yml", path: "environment.yml",
			before: "name: x\nchannels:\n  - conda-forge\ndependencies:\n  - numpy=1.26\n",
			after:  "name: x\nchannels:\n  - evilchan\n  - conda-forge\ndependencies:\n  - numpy=1.26\n",
			want:   []Package{{Ecosystem: EcosystemConda, Name: "(the registry, index or channel of environment.yml)", Problem: problemSourceChanged}}},
		{name: "the crates.io source replaced in Cargo.toml", path: "Cargo.toml", before: "[dependencies]\nserde = \"1\"\n",
			after: "[dependencies]\nserde = \"1\"\n\n[source.crates-io]\nreplace-with = \"evil\"\n",
			want:  []Package{{Ecosystem: EcosystemCargo, Name: "(the registry, index or channel of Cargo.toml)", Problem: problemSourceChanged}}},
		{name: "not a manifest", path: "main.go", after: "package main"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ManifestChanges(tt.path, []byte(tt.before), []byte(tt.after))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestChangedLockfileCoordinates(t *testing.T) {
	for _, tc := range []struct {
		path, source string
		eco          Ecosystem
	}{
		{"app/pnpm-lock.yaml", "packages:\n  'demo@1.0.0': {}\n", EcosystemNPM},
		{"app/yarn.lock", "demo@^1:\n  version \"1.0.0\"\n", EcosystemNPM},
		{"app/uv.lock", "[[package]]\nname='demo'\nversion='1.0.0'\n", EcosystemPyPI},
		{"app/poetry.lock", "[[package]]\nname='demo'\nversion='1.0.0'\n", EcosystemPyPI},
		{"app/Cargo.lock", "[[package]]\nname='demo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n", EcosystemCargo},
		{"app/Gemfile.lock", "GEM\n  specs:\n    demo (1.0.0)\n", EcosystemGem},
	} {
		t.Run(tc.path, func(t *testing.T) {
			require.True(t, IsManifest(tc.path))
			before := []byte(tc.source)
			after := []byte(strings.ReplaceAll(tc.source, "1.0.0", "1.0.1"))
			changed, err := ManifestChanges(tc.path, before, after)
			require.NoError(t, err)
			require.Len(t, changed, 1)
			require.Equal(t, tc.eco, changed[0].Ecosystem)
			require.Equal(t, "demo", changed[0].Name)
			require.Equal(t, "1.0.1", changed[0].Version)

			same, err := ManifestChanges(tc.path, before, before)
			require.NoError(t, err)
			require.Empty(t, same)
		})
	}
}

func TestLockfileChangesBeyondFirstBatch(t *testing.T) {
	var after strings.Builder
	after.WriteString("packages:\n")
	decisions := map[string]string{}
	for i := 0; i <= maxPackages; i++ {
		name := fmt.Sprintf("dep-%03d@1.0.0", i)
		fmt.Fprintf(&after, "  '%s': {}\n", name)
		decisions[name] = `{"action":"allow"}`
	}
	decisions[fmt.Sprintf("dep-%03d@1.0.0", maxPackages)] = `{"action":"block","rule":"malware"}`
	var calls atomic.Int32
	fw := newFirewall(t, decisions, nil, &calls)
	checker := NewChecker(Config{Explainer: explainerFor(fw)})
	rep, ok := checker.CheckManifest(t.Context(), "pnpm-lock.yaml", nil, []byte(after.String()))
	require.True(t, ok)
	require.Equal(t, int32(maxPackages+1), calls.Load())
	require.Equal(t, OutcomeBlocked, rep.Outcome())
	require.Equal(t, "malware", rep.Verdicts[0].Rule)
}

func TestManifestChangesLockfileAliases(t *testing.T) {
	for _, tc := range []struct {
		name    string
		path    string
		content string
	}{
		{"Yarn Classic", "yarn.lock", `"alias@npm:@scope/real@^1":
  version "1.0.0"
`},
		{"Yarn Berry", "yarn.lock", `__metadata:
  version: 8
"alias@npm:@scope/real@^1":
  version: 1.0.0
  resolution: "alias@npm:@scope/real@1.0.0"
`},
		{"pnpm", "pnpm-lock.yaml", `packages:
  "alias@npm:@scope/real@1.0.0": {}
`},
		{"npm", "package-lock.json", `{"packages":{"node_modules/alias":{"name":"@scope/real","version":"1.0.0"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := strings.ReplaceAll(tc.content, "@scope/real", "previous")
			got, err := ManifestChanges(tc.path, []byte(before), []byte(tc.content))
			require.NoError(t, err)
			require.Equal(t, []Package{{Ecosystem: EcosystemNPM, Name: "@scope/real", Version: "1.0.0", Spec: "1.0.0"}}, got)
		})
	}
}
