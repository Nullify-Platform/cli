package pkgpolicy

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInstallInputs(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"package.json":         `{"dependencies":{"a":"1.0.0"}}`,
		"package-lock.json":    `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/b":{"version":"2.0.0"},"node_modules/b":{"version":"1.0.0"}}}`,
		"requirements-dev.txt": "b==2.0.0\n",
		"requirements.txt":     "-r requirements-dev.txt\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0600))
	}
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{
		"a@1.0.0": `{"action":"allow"}`, "b@1.0.0": `{"action":"allow"}`, "b@2.0.0": `{"action":"block","rule":"malware"}`,
	}, nil, &calls)
	c := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: true})
	for _, command := range []string{"npm ci", "npm install", "pip install -r requirements-dev.txt", "pip3 install --requirement=requirements-dev.txt", "pip install -rrequirements-dev.txt a==1.0.0"} {
		t.Run(command, func(t *testing.T) {
			for _, ps := range []bool{false, true} {
				pkgs, ok := InstallPackages(command, dir, ps)
				require.True(t, ok)
				rep := c.Check(t.Context(), pkgs)
				require.Equal(t, OutcomeBlocked, rep.Outcome())
				require.Equal(t, "malware", rep.Verdicts[0].Rule)
			}
		})
	}
	for _, command := range []string{"pip install -r ../requirements.txt", "pip install -r requirements.txt", "pip install -r requirements-missing.txt", "cd .. && npm ci"} {
		rep, ok := c.CheckCommand(t.Context(), command, dir)
		require.True(t, ok)
		require.Equal(t, OutcomeBlocked, rep.Outcome(), command)
	}
}

func TestPolicyActivationDuringSession(t *testing.T) {
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{"b@1.0.0": `{"action":"block","rule":"malware"}`}, nil, &calls)
	c := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: true})
	first, _ := c.CheckCommand(t.Context(), "npm i a@1.0.0", "")
	require.Equal(t, OutcomeBlocked, first.Outcome())
	second, _ := c.CheckCommand(t.Context(), "npm i b@1.0.0", "")
	require.Equal(t, StatusBlocked, second.Verdicts[0].Status)
	require.Equal(t, int32(2), calls.Load())
}

func TestDeviceDecisions(t *testing.T) {
	input := []devicePackage{{"a", "1.0.0"}}
	for _, body := range []string{`null`, `[]`, `[{"action":"allow","name":"a","version":"2.0.0","ecosystem":"npm"}]`, `[{"action":"unknown","name":"a","version":"1.0.0","ecosystem":"npm"}]`} {
		_, err := parseDeviceReply(EcosystemNPM, input, []byte(body))
		require.ErrorIs(t, err, ErrFirewall)
	}
	replies, err := parseDeviceReply(EcosystemNPM, input, []byte(`[{"action":"block","name":"a","version":"1.0.0","ecosystem":"npm"}]`))
	require.NoError(t, err)
	require.Equal(t, "block", replies[0].Action)
}

func TestPrivateSourceDoesNotReachReport(t *testing.T) {
	rep, _ := NewChecker(Config{DenyUnchecked: true}).CheckCommand(t.Context(), "pip install https://name:secret@example.org/demo.whl?token=secret", "")
	require.Equal(t, OutcomeBlocked, rep.Outcome())
	require.NotContains(t, rep.Text(), "secret")
	require.NotContains(t, rep.Denial(), "secret")
	require.NotContains(t, rep.JSON().Packages[0].Name, "secret")
}

func TestPrivateManifestSource(t *testing.T) {
	for _, gateway := range []string{"", "tenant.pkg.example"} {
		checker := NewChecker(Config{Gateway: gateway, DenyUnchecked: true})
		data := []byte(`{"dependencies":{"demo":"https://name:secret@example.org/demo.tgz?token=secret"}}`)
		rep, ok := checker.CheckManifest(t.Context(), "package.json", nil, data)
		require.True(t, ok)
		require.Equal(t, OutcomeBlocked, rep.Outcome())
		require.NotContains(t, rep.Summary(), "secret")
		require.NotContains(t, rep.Denial(), "secret")
		require.NotContains(t, rep.Text(), "secret")
		require.Empty(t, rep.JSON().Packages[0].Version)
	}
}

func TestFirstDownloadRequiresGateway(t *testing.T) {
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{"demo@1.0.0": `{"action":"allow","rule":"cooldown_unknown"}`}, nil, &calls)
	rep, _ := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: true}).CheckCommand(t.Context(), "npm i demo@1.0.0", "")
	require.Equal(t, OutcomeBlocked, rep.Outcome())
	require.Equal(t, RulingDeny, rep.JSON().Verdict)
	require.Equal(t, "cooldown_unknown", rep.Verdicts[0].Rule)
}

func TestManagedLockfileSources(t *testing.T) {
	const gateway = "tenant.pkg.example"
	for _, tc := range []struct {
		url     string
		trusted bool
	}{
		{"https://tenant.pkg.example/npm/@scope/demo/-/demo-1.0.0.tgz", true},
		{"https://other.pkg.example/npm/@scope/demo/-/demo-1.0.0.tgz", false},
		{"https://tenant.pkg.example/npm/other/-/demo-1.0.0.tgz", false},
		{"https://tenant.pkg.example/npm/@scope/demo/-/demo-1.0.0.tgz?token=secret", false},
		{"https://user:secret@tenant.pkg.example/npm/@scope/demo/-/demo-1.0.0.tgz", false},
	} {
		data := []byte(`{"packages":{"node_modules/@scope/demo":{"version":"1.0.0","resolved":"` + tc.url + `"}}}`)
		pkgs, err := ManifestChanges("package-lock.json", nil, data)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		require.Equal(t, problemOtherSource, pkgs[0].Problem)
		require.Equal(t, tc.trusted, NewChecker(Config{Gateway: gateway}).preparePackage(pkgs[0]).Problem == "")
		require.Equal(t, problemOtherSource, NewChecker(Config{}).preparePackage(pkgs[0]).Problem)
	}
}

func TestAdditionalManagerManifests(t *testing.T) {
	for _, tc := range []struct{ file, body, command, name, version string }{
		{"go.mod", "module example.org/test\nrequire example.org/Mixed v1.2.3\n", "go mod download", "example.org/Mixed", "v1.2.3"},
		{"Cargo.toml", "[dependencies]\nserde = '=1.2.3'\n", "cargo fetch", "serde", "1.2.3"},
		{"Gemfile", "source 'https://rubygems.org'\ngem 'rack', '1.2.3'\n", "bundle install", "rack", "1.2.3"},
		{"pixi.toml", "[workspace]\nchannels=['conda-forge']\n[dependencies]\ndemo = '==1.2.3'\n", "pixi install", "demo", "1.2.3"},
	} {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0600))
		pkgs, ok := InstallPackages(tc.command, dir, false)
		require.True(t, ok, tc.command)
		require.Len(t, pkgs, 1, tc.command)
		require.Equal(t, tc.name, pkgs[0].Name, tc.command)
		require.Equal(t, tc.version, pkgs[0].Version, tc.command)
		require.Empty(t, pkgs[0].Problem, tc.command)
	}
	changed, err := ManifestChanges("go.mod", []byte("require example.org/lower v1.0.0\n"), []byte("require example.org/Lower v1.0.0\n"))
	require.NoError(t, err)
	require.Len(t, changed, 1)
	require.Equal(t, "example.org/Lower", changed[0].Name)
}

func TestStrictInstallVersions(t *testing.T) {
	checker := NewChecker(Config{DenyUnchecked: true})
	for _, command := range []string{"go get example.org/pkg@latest", "go install example.org/pkg@v1", "cargo install example --version ^1.0.0", "cargo add example@1.0.0", "gem install example -v '~> 1.0'", "bundle add example"} {
		rep, ok := checker.CheckCommand(t.Context(), command, t.TempDir())
		require.True(t, ok, command)
		require.Equal(t, OutcomeBlocked, rep.Outcome(), command)
		require.Contains(t, rep.Text(), "pin an exact package version", command)
	}
}

func TestInstallChecksTheLockedVersions(t *testing.T) {
	const manifest = `{"name":"fixture","version":"1.0.0","private":true,"workspaces":["a"],`
	locked := []string{"lodash 4.17.20", "minimist 1.2.8", "mkdirp 0.5.6"}
	with := func(more ...string) []string { return append(slices.Clone(locked), more...) }
	for _, tc := range []struct {
		name, project, command string
		files                  map[string]string
		want                   []string
	}{
		{name: "npm", project: "npm", command: "npm ci", want: locked},
		{name: "npm without a frozen lockfile", project: "npm", command: "npm install", want: locked},
		{name: "pnpm", project: "pnpm", command: "pnpm install --frozen-lockfile", want: locked},
		{name: "pnpm without a frozen lockfile", project: "pnpm", command: "pnpm install", want: locked},
		{name: "yarn", project: "yarn", command: "yarn install --frozen-lockfile", want: locked},
		{name: "yarn berry", project: "yarn-berry", command: "yarn install --immutable", want: locked},
		{name: "bun", project: "bun", command: "bun install --frozen-lockfile", want: locked},
		{name: "uv", project: "uv", command: "uv sync --frozen", want: []string{"jinja2 3.1.2", "markupsafe 2.1.5"}},
		{name: "poetry", project: "poetry", command: "poetry install", want: []string{"jinja2 3.1.2", "markupsafe 2.1.5"}},
		{name: "cargo", project: "cargo", command: "cargo fetch --locked", want: []string{"itoa 1.0.1", "memchr 2.4.0"}},
		{name: "bundler", project: "bundler", command: "bundle install --frozen", want: []string{"nokogiri 1.15.2", "racc 1.7.3", "rack 2.2.6"}},
		{name: "a range that the lockfile does not satisfy", project: "pnpm", command: "pnpm install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^5.0.0"}}`}, want: with("lodash ^5.0.0")},
		{name: "a dependency that the lockfile does not have", project: "npm", command: "npm install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^4.17.20","left-pad":"^1.3.0"}}`}, want: with("left-pad ^1.3.0")},
		{name: "tilde ranges, an override of one parent and a patched package", project: "pnpm", command: "pnpm install",
			files: map[string]string{
				"package.json":        `{"name":"app","dependencies":{"@babel/code-frame":"~7.10.4","semver":"^7.0.0"}}`,
				"pnpm-workspace.yaml": "overrides:\n  '@babel/code-frame@7.10.4>semver': 7.8.6\npatchedDependencies:\n  semver@7.7.0: patches/semver@7.7.0.patch\n",
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\noverrides:\n  '@babel/code-frame@7.10.4>semver': 7.8.6\npatchedDependencies:\n  semver@7.7.0: 66ccbe7e\n" +
					"importers:\n  .:\n    dependencies:\n      '@babel/code-frame':\n        specifier: ~7.10.4\n        version: 7.10.4\n" +
					"      semver:\n        specifier: ^7.0.0\n        version: 7.7.0(patch_hash=66ccbe7e)\n" +
					"packages:\n  '@babel/code-frame@7.10.4':\n    resolution: {integrity: sha512-a}\n  semver@7.7.0:\n    resolution: {integrity: sha512-b}\n  semver@7.8.6:\n    resolution: {integrity: sha512-c}\n" +
					"snapshots:\n  '@babel/code-frame@7.10.4':\n    dependencies:\n      semver: 7.8.6\n  semver@7.7.0(patch_hash=66ccbe7e): {}\n  semver@7.8.6: {}\n",
			}, want: []string{"@babel/code-frame 7.10.4", "semver 7.7.0", "semver 7.8.6"}},
		{name: "a new workspace folder", project: "pnpm", command: "pnpm install",
			files: map[string]string{"pnpm-workspace.yaml": "packages:\n  - '*'\n", "b/package.json": `{"name":"b","dependencies":{"left-pad":"^1.3.0"}}`}, want: with("left-pad ^1.3.0")},
		{name: "a git dependency", project: "bun", command: "bun install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"github:lodash/lodash"}}`}, want: with("lodash github:lodash/lodash: " + problemNotRegistry)},
		{name: "a link to a folder", project: "yarn-berry", command: "yarn install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^4.17.20","local":"link:./a"}}`}, want: locked},
		{name: "a changed override", project: "pnpm", command: "pnpm install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^4.17.20"},"pnpm":{"overrides":{"minimist":"^2.0.0"}}}`},
			want:  with("lodash ^4.17.20", "mkdirp ^0.5.1")},
		{name: "a lockfile that the configuration turns off", project: "npm", command: "npm install",
			files: map[string]string{".npmrc": "package-lock=false\n"}, want: with("lodash ^4.17.20", "mkdirp ^0.5.1")},
		{name: "an update", project: "pnpm", command: "pnpm update", want: with("lodash ^4.17.20", "mkdirp ^0.5.1")},
		{name: "a lockfile with a different download address", project: "yarn", command: "yarn install --frozen-lockfile",
			files: map[string]string{"yarn.lock": "lodash@^4.17.20:\n  version \"4.17.20\"\n  resolved \"https://example.org/lodash-4.17.20.tgz\"\n\nmkdirp@^0.5.1:\n  version \"0.5.6\"\n"},
			want:  []string{"lodash 4.17.20: " + problemOtherSource, "mkdirp 0.5.6"}},
		{name: "an empty lockfile", project: "pnpm", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"pnpm-lock.yaml": ""}, want: []string{"lodash ^4.17.20", "mkdirp ^0.5.1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			dir := t.TempDir()
			require.NoError(t, os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "installs", tc.project))))
			for name, body := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
			}

			pkgs, ok := InstallPackages(tc.command, dir, false)

			require.True(t, ok)
			got := map[string]bool{}
			for _, p := range pkgs {
				got[strings.TrimSuffix(p.Name+" "+cmp.Or(p.Version, p.Spec)+": "+p.Problem, ": ")] = true
			}
			require.ElementsMatch(t, tc.want, slices.Collect(maps.Keys(got)))
		})
	}
}

func TestInstallChecksEachPackageOfALargeLockfile(t *testing.T) {
	entries, decisions := []string{`"":{"name":"fixture","version":"1.0.0"}`}, map[string]string{"dep-119@1.0.0": `{"action":"block","rule":"malware"}`}
	for i := range 119 {
		decisions[fmt.Sprintf("dep-%d@1.0.0", i)] = `{"action":"allow"}`
	}
	for i := range 120 {
		entries = append(entries, fmt.Sprintf(`"node_modules/dep-%d":{"version":"1.0.0"}`, i))
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"fixture","version":"1.0.0"}`), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{`+strings.Join(entries, ",")+`}}`), 0o600))
	var calls atomic.Int32
	fw := newFirewall(t, decisions, nil, &calls)

	rep, ok := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: true}).CheckCommand(t.Context(), "npm ci", dir)

	require.True(t, ok)
	require.Equal(t, int32(120), calls.Load())
	require.Len(t, rep.Verdicts, 120)
	require.Equal(t, "dep-119", rep.Verdicts[0].Package.Name)
	require.Equal(t, StatusBlocked, rep.Verdicts[0].Status)
	require.Equal(t, StatusAllowed, rep.Verdicts[1].Status)
}
