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
	locked := []string{"lodash 4.18.1", "minimist 1.2.8", "mkdirp 0.5.6"}
	with := func(more ...string) []string { return append(slices.Clone(locked), more...) }
	declared := func(more ...string) []string { return append(more, "lodash ^4.18.1", "mkdirp ^0.5.1") }
	const yarnRoot = `{"name":"fixture","workspaces":["a"],"dependencies":{"lodash":"^4.18.1"}`
	unreadable := []string{manifestName + " : " + problemInputs}
	unreadableLock := append(slices.Clone(unreadable), "lodash ^4.18.1", "mkdirp ^0.5.1")
	for _, tc := range []struct {
		name, project, command string
		files                  map[string]string
		want                   []string
	}{
		{name: "npm", project: "npm", command: "npm ci", want: locked},
		{name: "npm without a frozen lockfile", project: "npm", command: "npm install", want: locked},
		{name: "pnpm", project: "pnpm", command: "pnpm install --frozen-lockfile", want: locked},
		{name: "pnpm without a frozen lockfile", project: "pnpm", command: "pnpm install", want: locked},
		{name: "pnpm with a flag that takes the frozen one back", project: "pnpm", command: "pnpm install --frozen-lockfile --no-frozen-lockfile", want: locked},
		{name: "pnpm with a value that takes the frozen flag back", project: "pnpm", command: "pnpm install --frozen-lockfile false", want: locked},
		{name: "pnpm ci", project: "pnpm", command: "pnpm ci", want: locked},
		{name: "yarn", project: "yarn", command: "yarn install --frozen-lockfile", want: locked},
		{name: "yarn without a frozen lockfile", project: "yarn", command: "yarn", want: locked},
		{name: "yarn 1 with the flag of yarn 2", project: "yarn", command: "yarn install --immutable", want: locked},
		{name: "yarn berry without a frozen lockfile", project: "yarn-berry", command: "yarn install", files: map[string]string{"package.json": yarnRoot + `,"packageManager":"yarn@4.5.0"}`},
			want: locked},
		{name: "a berry lockfile that yarn 1 ignores", project: "yarn-berry", command: "yarn install --immutable", want: declared(yarnOneIgnores)},
		{name: "a yarn 1 that does not read packageManager", project: "yarn-berry", command: "yarn install --immutable",
			files: map[string]string{"package.json": yarnRoot + `,"packageManager":"yarn@4.5.0"}`, "bin/yarn": "", "bin/node_modules/yarn/package.json": `{"name":"yarn","version":"1.22.19"}`},
			want:  declared(yarnOneIgnores)},
		{name: "a yarn 1 that starts the release of the project", project: "yarn-berry", command: "yarn install --immutable",
			files: map[string]string{".yarnrc.yml": "yarnPath: .yarn/releases/yarn-4.5.0.cjs\n", "bin/yarn": "", "bin/node_modules/yarn/package.json": `{"name":"yarn","version":"1.22.19"}`}, want: locked},
		{name: "yarn berry", project: "yarn-berry", command: "yarn install --immutable", files: map[string]string{"package.json": yarnRoot + `,"packageManager":"yarn@4.5.0"}`}, want: locked},
		{name: "bun", project: "bun", command: "bun install --frozen-lockfile", want: locked},
		{name: "bun without a frozen lockfile", project: "bun", command: "bun install", want: locked},
		{name: "bun that resolves every version again", project: "bun", command: "bun install --force", want: with("lodash ^4.18.1", "mkdirp ^0.5.1")},
		{name: "bun ci", project: "bun", command: "bun ci", want: locked},
		{name: "uv", project: "uv", command: "uv sync --frozen", want: []string{"jinja2 3.1.6", "markupsafe 2.1.5"}},
		{name: "uv with a fresh cache", project: "uv", command: "uv sync --frozen --refresh", want: []string{"jinja2 3.1.6", "markupsafe 2.1.5"}},
		{name: "uv without a frozen lockfile", project: "uv", command: "uv sync", want: []string{"jinja2 3.1.6", "markupsafe 2.1.5"}},
		{name: "uv with a range that the lockfile does not satisfy", project: "uv", command: "uv sync",
			files: map[string]string{"pyproject.toml": "[project]\nname = \"x\"\ndependencies = [\"jinja2>=4\"]\n"}, want: []string{"jinja2 >=4", "jinja2 3.1.6", "markupsafe 2.1.5"}},
		{name: "cargo without a frozen lockfile", project: "cargo", command: "cargo fetch", want: []string{"itoa 1.0.1", "memchr 2.4.0"}},
		{name: "bundler without a frozen lockfile", project: "bundler", command: "bundle install", want: []string{"nokogiri 1.19.5", "racc 1.7.3", "rack 2.2.26"}},
		{name: "poetry", project: "poetry", command: "poetry install", want: []string{"jinja2 3.1.6", "markupsafe 2.1.5"}},
		{name: "cargo", project: "cargo", command: "cargo fetch --locked", want: []string{"itoa 1.0.1", "memchr 2.4.0"}},
		{name: "bundler with new downloads", project: "bundler", command: "bundle install --frozen --redownload", want: []string{"nokogiri 1.19.5", "racc 1.7.3", "rack 2.2.26"}},
		{name: "bundler", project: "bundler", command: "bundle install --frozen", want: []string{"nokogiri 1.19.5", "racc 1.7.3", "rack 2.2.26"}},
		{name: "a range that the lockfile does not satisfy", project: "pnpm", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^5.0.0"}}`}, want: with("lodash ^5.0.0")},
		{name: "a dependency that the lockfile does not have", project: "npm", command: "npm install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^4.18.1","left-pad":"^1.3.0"}}`}, want: with("left-pad ^1.3.0")},
		{name: "tilde ranges, an override of one parent and a patched package", project: "pnpm", command: "pnpm install --frozen-lockfile",
			files: map[string]string{
				"package.json":        `{"name":"app","dependencies":{"@babel/code-frame":"~7.10.4","semver":"^7.0.0"}}`,
				"pnpm-workspace.yaml": "overrides:\n  '@babel/code-frame@7.10.4>semver': 7.8.6\npatchedDependencies:\n  semver@7.7.0: patches/semver@7.7.0.patch\n",
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\noverrides:\n  '@babel/code-frame@7.10.4>semver': 7.8.6\npatchedDependencies:\n  semver@7.7.0: 66ccbe7e\n" +
					"importers:\n  .:\n    dependencies:\n      '@babel/code-frame':\n        specifier: ~7.10.4\n        version: 7.10.4\n" +
					"      semver:\n        specifier: ^7.0.0\n        version: 7.7.0(patch_hash=66ccbe7e)\n" +
					"packages:\n  '@babel/code-frame@7.10.4':\n    resolution: {integrity: sha512-a}\n  semver@7.7.0:\n    resolution: {integrity: sha512-b}\n  semver@7.8.6:\n    resolution: {integrity: sha512-c}\n" +
					"snapshots:\n  '@babel/code-frame@7.10.4':\n    dependencies:\n      semver: 7.8.6\n  semver@7.7.0(patch_hash=66ccbe7e): {}\n  semver@7.8.6: {}\n",
			}, want: []string{"@babel/code-frame 7.10.4", "semver 7.7.0", "semver 7.8.6"}},
		{name: "a new workspace folder", project: "pnpm", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"pnpm-workspace.yaml": "packages:\n  - '*'\n", "b/package.json": `{"name":"b","dependencies":{"left-pad":"^1.3.0"}}`}, want: with("left-pad ^1.3.0")},
		{name: "a git dependency", project: "bun", command: "bun install --frozen-lockfile",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"github:lodash/lodash"}}`}, want: with("lodash github:lodash/lodash: " + problemNotRegistry)},
		{name: "a link to a folder", project: "yarn-berry", command: "yarn install --immutable",
			files: map[string]string{"package.json": manifest + `"packageManager":"yarn@4.5.0","dependencies":{"lodash":"^4.18.1","local":"link:./a"}}`}, want: locked},
		{name: "a peer dependency of the project", project: "pnpm", command: "pnpm install",
			files: map[string]string{"package.json": manifest + `"dependencies":{"lodash":"^4.18.1"},"peerDependencies":{"is-number":"^7.0.0"}}`},
			want:  with("is-number ^7.0.0")},
		{name: "a lockfile that the configuration turns off", project: "npm", command: "npm install",
			files: map[string]string{".npmrc": "package-lock=false\n"}, want: with("lodash ^4.18.1", "mkdirp ^0.5.1")},
		{name: "an update", project: "pnpm", command: "pnpm update", want: declared()},
		{name: "a lockfile with a different download address", project: "yarn", command: "yarn install --frozen-lockfile",
			files: map[string]string{"yarn.lock": "# yarn lockfile v1\nlodash@^4.18.1:\n  version \"4.18.1\"\n  resolved \"https://example.org/lodash-4.18.1.tgz\"\n\nmkdirp@^0.5.1:\n  version \"0.5.6\"\n  resolved \"https://registry.yarnpkg.com/mkdirp/-/mkdirp-0.5.6.tgz\"\n"},
			want:  []string{"lodash 4.18.1: " + problemOtherSource, "mkdirp 0.5.6"}},
		{name: "an empty lockfile", project: "pnpm", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"pnpm-lock.yaml": ""}, want: []string{"lodash ^4.18.1", "mkdirp ^0.5.1"}},
		{name: "a yarn 1 lockfile of another version", project: "yarn", command: "yarn install --frozen-lockfile",
			files: map[string]string{"yarn.lock": "# yarn lockfile v2\nlodash@^4.18.1:\n  version \"4.18.1\"\nmkdirp@^0.5.1:\n  version \"0.5.6\"\n"},
			want:  []string{"lodash ^4.18.1", "mkdirp ^0.5.1", "yarn.lock : Yarn can ignore it, because it does not have the one line '# yarn lockfile v1'"}},
		{name: "a yarn 1 lockfile with a second version line", project: "yarn", command: "yarn install --frozen-lockfile",
			files: map[string]string{"yarn.lock": "# yarn lockfile v1\nlodash@^4.18.1: # yarn lockfile v2\n  version \"4.18.1\"\nmkdirp@^0.5.1:\n  version \"0.5.6\"\n"},
			want:  []string{"lodash ^4.18.1", "mkdirp ^0.5.1", "yarn.lock : Yarn can ignore it, because it does not have the one line '# yarn lockfile v1'"}},
		{name: "npm with a frozen flag that it ignores", project: "npm", command: "npm install --frozen-lockfile",
			files: map[string]string{"package-lock.json": `{"packages":{"":{"dependencies":{"lodash":"^4.18.1"}},"a":{"name":"a","version":"1.0.0","dependencies":{"mkdirp":"^0.5.1"}},"node_modules/lodash":{"version":"4.18.1"},"node_modules/mkdirp":{"version":"0.5.6","dependencies":{"minimist":"^1.2.6"}}}}`},
			want:  []string{"lodash 4.18.1", "mkdirp 0.5.6", "minimist ^1.2.6"}},
		{name: "a second address in other letters", project: "npm", command: "npm ci",
			files: map[string]string{"package-lock.json": `{"packages":{"node_modules/lodash":{"version":"4.18.1","resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz","Resolved":"https://registry.npmjs.org/lodash/-/lodash-4.18.1.tgz"}}}`}, want: unreadableLock},
		{name: "a second list of packages", project: "npm", command: "npm install",
			files: map[string]string{"package-lock.json": `{"packages":{"node_modules/lodash":{"version":"4.17.21"}},"Packages":{"node_modules/lodash":{"version":"4.18.1"}}}`}, want: unreadableLock},
		{name: "a repeated list of packages", project: "npm", command: "npm ci",
			files: map[string]string{"package-lock.json": `{"packages":{"node_modules/lodash":{"version":"4.17.21"}},"packages":{"node_modules/mkdirp":{"version":"0.5.6"}}}`}, want: unreadableLock},
		{name: "a second list of dependencies in other letters", project: "npm", command: "npm install",
			files: map[string]string{"package.json": `{"dependencies":{"lodash":"^5.0.0"},"Dependencies":{"lodash":"^4.18.1"}}`}, want: unreadable},
		{name: "dependencies whose names differ in case", project: "npm", command: "npm install",
			files: map[string]string{"package.json": `{"dependencies":{"JSONStream":"1.3.5","jsonstream":"1.0.3"}}`, "package-lock.json": `{"packages":{"node_modules/JSONStream":{"version":"1.3.5"},"node_modules/jsonstream":{"version":"1.0.3"}}}`},
			want:  []string{"JSONStream 1.3.5", "jsonstream 1.0.3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			dir := t.TempDir()
			require.NoError(t, os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "installs", tc.project))))
			for name, body := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700))
			}
			t.Setenv("PATH", filepath.Join(dir, "bin"))

			require.ElementsMatch(t, tc.want, checkedPackages(t, tc.command, dir))
		})
	}
}

// yarnOneIgnores is the answer for a Yarn 2 lockfile in a project that runs Yarn 1.
const yarnOneIgnores = "yarn.lock : Yarn 1 does not read it and can install other versions. Use Yarn 2 or later"

func checkedPackages(t *testing.T, command, dir string) []string {
	t.Helper()
	pkgs, ok := InstallPackages(command, dir, false)
	require.True(t, ok)
	got := map[string]bool{}
	for _, p := range pkgs {
		got[strings.TrimSuffix(p.Name+" "+cmp.Or(p.Version, p.Spec)+": "+p.Problem, ": ")] = true
	}
	return slices.Collect(maps.Keys(got))
}

func TestInstallChecksWhatTheManagerResolvesItself(t *testing.T) {
	const (
		packageJSON  = `{"name":"x","version":"1.0.0","dependencies":{"is-number":"^7.0.0","is-odd":"^3.0.0"}}`
		pnpmImporter = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      is-number:\n        specifier: ^7.0.0\n        version: 7.0.0\n" +
			"      is-odd:\n        specifier: ^3.0.0\n        version: 3.0.1\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-a}\n"
		pnpmOdd   = "  is-odd@3.0.1:\n    resolution: {integrity: sha512-b}\n"
		pyproject = "[project]\nname = \"x\"\ndependencies = [\"six>=1.16\", \"idna>=3\"]\n"
		idna      = "[[package]]\nname = \"idna\"\nversion = \"3.7\"\n"
		six       = "[[package]]\nname = \"six\"\nversion = \"1.17.0\"\n"
		cargoTOML = "[package]\nname = \"x\"\n[dependencies]\nitoa = \"1\"\nfast = { package = \"ryu\", version = \"1\" }\n"
		itoa      = "[[package]]\nname = \"itoa\"\nversion = \"1.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
		gemfile   = "source \"https://rubygems.org\"\ngem \"rack\"\ngem \"rake\"\n"
		rack      = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n"
		bunRoot   = `{"lockfileVersion":1,"workspaces":{"":{"name":"x","dependencies":{"is-number":"^7.0.0","is-odd":"^3.0.0"}}},"packages":{"is-number":["is-number@7.0.0","",{},"sha512-a"]`
		yarnRoot  = `{"dependencies":{"ms":"^2.0.0"}}`
		yarnLocal = `{"dependencies":{"ms":"^2.0.0","lib":"file:./lib"}}`
		yarnMS    = "# yarn lockfile v1\nms@^2.0.0:\n  version \"2.0.0\"\n  resolved \"https://registry.yarnpkg.com/ms/-/ms-2.0.0.tgz\"\n"
		isNumber  = "https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz"
	)
	unreadable := []string{"ms ^2.0.0", manifestName + " : " + problemInputs}
	yarnWith := func(lines string) map[string]string {
		return map[string]string{"package.json": yarnRoot, "yarn.lock": yarnMS + lines}
	}
	for _, tc := range []struct {
		name, command string
		files         map[string]string
		want          []string
	}{
		{name: "pnpm, no package", command: "pnpm install --frozen-lockfile", files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": pnpmImporter + "snapshots:\n  is-number@7.0.0: {}\n"},
			want: []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "pnpm, no snapshot", command: "pnpm install --frozen-lockfile", files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": pnpmImporter + pnpmOdd + "snapshots:\n  is-number@7.0.0: {}\n"},
			want: []string{"is-number 7.0.0", "is-odd 3.0.1", "is-odd ^3.0.0"}},
		{name: "pnpm, a directory field on a registry package", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": pnpmImporter + "  is-odd@3.0.1:\n    resolution: {directory: x, integrity: sha512-b}\nsnapshots:\n  is-number@7.0.0: {}\n  is-odd@3.0.1: {}\n"},
			want:  []string{"is-number 7.0.0", "is-odd 3.0.1"}},
		{name: "pnpm, a directory type for a registry range", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": pnpmImporter + "  is-odd@3.0.1:\n    resolution: {directory: x, type: directory}\nsnapshots:\n  is-number@7.0.0: {}\n  is-odd@3.0.1: {}\n"},
			want:  []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "pnpm, a version of another package", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": strings.Replace(pnpmImporter, "version: 3.0.1", "version: is-number@7.0.0", 1) + "snapshots:\n  is-number@7.0.0: {}\n"},
			want:  []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "pnpm, no package for a dependency of a package", command: "pnpm install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "pnpm-lock.yaml": pnpmImporter + pnpmOdd + "snapshots:\n  is-number@7.0.0: {}\n  is-odd@3.0.1:\n    dependencies:\n      is-number: 6.0.0\n"},
			want:  []string{"is-number 7.0.0", "is-odd 3.0.1", "is-number 6.0.0: " + problemInputs}},
		{name: "yarn 1, no download address", command: "yarn install --frozen-lockfile", files: map[string]string{"package.json": packageJSON, "yarn.lock": "# yarn lockfile v1\nis-number@^7.0.0, is-odd@^3.0.0:\n  version \"7.0.0\"\n"},
			want: []string{"is-number 7.0.0", "is-number ^7.0.0", "is-odd ^3.0.0"}},
		{name: "yarn 1, the entry of another package", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "yarn.lock": "# yarn lockfile v1\nis-number@^7.0.0, is-odd@^3.0.0:\n  version \"7.0.0\"\n  resolved \"https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz\"\n"},
			want:  []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "yarn 1, a folder whose package.json is newer than the lockfile", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": yarnLocal, "yarn.lock": yarnMS + "\"lib@file:./lib\":\n  version \"1.0.0\"\n",
				"lib/package.json": `{"name":"lib","version":"1.0.0","dependencies":{"is-number":"^7.0.0"},"devDependencies":{"is-odd":"^3.0.0"}}`},
			want: []string{"ms 2.0.0", "is-number ^7.0.0"}},
		{name: "yarn 1, folders that other folders need", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": yarnLocal, "yarn.lock": yarnMS,
				"lib/package.json": `{"dependencies":{"two":"file:../two"},"optionalDependencies":{"three":"link:./three"}}`,
				"two/package.json": `{"dependencies":{"is-number":"^7.0.0","lib":"../lib"}}`, "lib/three/package.json": `{"dependencies":{"is-odd":"^3.0.0"}}`},
			want: []string{"ms 2.0.0", "is-number ^7.0.0", "is-odd ^3.0.0"}},
		{name: "yarn 1, a folder that only the lockfile names", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": yarnRoot, "yarn.lock": yarnMS + "  dependencies:\n    lib \"file:./lib\"\n", "lib/package.json": `{"dependencies":{"is-number":"^7.0.0"}}`},
			want:  []string{"ms 2.0.0", "is-number ^7.0.0"}},
		{name: "yarn 1, a resolution to a folder", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": `{"dependencies":{"ms":"^2.0.0"},"resolutions":{"ms":"file:./lib"}}`, "yarn.lock": "# yarn lockfile v1\n\"ms@file:./lib\", ms@^2.0.0:\n  version \"2.0.0\"\n", "lib/package.json": `{"dependencies":{"is-number":"^7.0.0"}}`},
			want:  []string{"is-number ^7.0.0"}},
		{name: "yarn 1, a folder with the name of a registry package", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": yarnLocal, "yarn.lock": yarnMS, "lib/package.json": `{"name":"is-odd","version":"3.0.1","dependencies":{"is-odd":"^3.0.0"}}`},
			want:  []string{"ms 2.0.0", "is-odd ^3.0.0"}},
		{name: "yarn 1, a folder outside the project", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": strings.Replace(yarnLocal, "./lib", "../lib", 1), "yarn.lock": yarnMS}, want: []string{"ms 2.0.0", "lib file:../lib: " + problemLocal}},
		{name: "yarn 1, a folder with a full path", command: "yarn install --frozen-lockfile",
			files: map[string]string{"package.json": strings.Replace(yarnLocal, "./lib", "/srv/lib", 1), "yarn.lock": yarnMS}, want: []string{"ms 2.0.0", "lib file:/srv/lib: " + problemLocal}},
		{name: "yarn 1, a colon after a field", command: "yarn install --frozen-lockfile", files: yarnWith("  resolved: \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, two names for a field", command: "yarn install --frozen-lockfile", files: yarnWith("  resolved, zz \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, a second address", command: "yarn install --frozen-lockfile", files: yarnWith("  resolved \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, an address with an escaped name", command: "yarn install --frozen-lockfile", files: yarnWith("  \"r\\u0065solved\" \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, two fields on a line", command: "yarn install --frozen-lockfile", files: yarnWith("  uid x resolved \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, a line end that only Yarn sees", command: "yarn install --frozen-lockfile", files: yarnWith("  uid x\r  resolved \"" + isNumber + "\"\n"), want: unreadable},
		{name: "yarn 1, a field after an empty line", command: "yarn install --frozen-lockfile", files: yarnWith("\n  uid x\n"), want: unreadable},
		{name: "yarn 1, a value on the line of an entry", command: "yarn install --frozen-lockfile", files: yarnWith("is-odd@^3.0.0: version \"3.0.1\"\n"), want: unreadable},
		{name: "yarn 1, each line that Yarn writes", command: "yarn install --frozen-lockfile",
			files: yarnWith("  uid x\r\n  integrity sha512-a+/b==\r\n  optionalDependencies:\r\n    \"@a/b\" latest\r\n\r\n\"@a/b@latest\", \"@a/b@>=1 <3\":\r\n  version \"2.0.0\"\r\n  resolved \"https://registry.yarnpkg.com/@a/b/-/b-2.0.0.tgz#0a\"\r\n"),
			want:  []string{"ms 2.0.0", "@a/b 2.0.0"}},
		{name: "yarn berry, Corepack told to run Yarn 1", command: "COREPACK_ENABLE_PROJECT_SPEC=0 yarn install --immutable",
			files: map[string]string{"package.json": `{"packageManager":"yarn@4.5.0","dependencies":{"ms":"^2.0.0"}}`, "yarn.lock": "__metadata:\n  version: 8\n\"ms@npm:^2.0.0\":\n  version: 2.0.0\n  resolution: \"ms@npm:2.0.0\"\n"},
			want:  []string{"ms ^2.0.0", yarnOneIgnores}},
		{name: "yarn berry, the entry of another package", command: "yarn install --immutable",
			files: map[string]string{".yarnrc.yml": "yarnPath: yarn.cjs\n", "package.json": packageJSON, "yarn.lock": "__metadata:\n  version: 8\n\"is-number@npm:^7.0.0, is-odd@npm:^3.0.0\":\n  version: 7.0.0\n  resolution: \"is-number@npm:7.0.0\"\n"},
			want:  []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "bun, no package", command: "bun install --frozen-lockfile", files: map[string]string{"package.json": packageJSON, "bun.lock": bunRoot + "}}"},
			want: []string{"is-number 7.0.0", "is-odd ^3.0.0"}},
		{name: "bun, no package for a dependency of a package", command: "bun install --frozen-lockfile",
			files: map[string]string{"package.json": packageJSON, "bun.lock": bunRoot + `,"is-odd":["is-odd@3.0.1","",{"dependencies":{"is-buffer":"^2.0.0"}},"sha512-b"]}}`},
			want:  []string{"is-number 7.0.0", "is-odd 3.0.1", "is-buffer ^2.0.0"}},
		{name: "uv, a path on a registry package", command: "uv sync --frozen",
			files: map[string]string{"pyproject.toml": pyproject, "uv.lock": idna + "source = { registry = \"https://pypi.org/simple\" }\n" + six + "source = { registry = \"https://pypi.org/simple\", path = \"x\" }\n"},
			want:  []string{"idna 3.7", "six 1.17.0"}},
		{name: "uv, a path for a registry range", command: "uv sync --frozen",
			files: map[string]string{"pyproject.toml": pyproject, "uv.lock": idna + "source = { registry = \"https://pypi.org/simple\" }\n" + six + "source = { path = \"x\" }\n"},
			want:  []string{"idna 3.7", "six >=1.16"}},
		{name: "poetry, an unknown source type", command: "poetry install",
			files: map[string]string{"pyproject.toml": pyproject, "poetry.lock": idna + six + "[package.source]\ntype = \"Directory\"\nreference = \"PyPI\"\nurl = \"x\"\n"},
			want:  []string{"idna 3.7", "six 1.17.0"}},
		{name: "poetry, no package", command: "poetry install", files: map[string]string{"pyproject.toml": pyproject, "poetry.lock": idna}, want: []string{"idna 3.7", "six >=1.16"}},
		{name: "cargo, no source on a registry package", command: "cargo fetch --locked",
			files: map[string]string{"Cargo.toml": cargoTOML, "Cargo.lock": itoa + "[[package]]\nname = \"ryu\"\nversion = \"1.0.23\"\n"}, want: []string{"itoa 1.0.1", "ryu 1"}},
		{name: "cargo, an address in single quotes", command: "cargo fetch --locked",
			files: map[string]string{"Cargo.toml": cargoTOML, "Cargo.lock": itoa + "[[package]]\nname = \"ryu\"\nversion = \"1.0.23\"\nsource = 'registry+https://example.org/index'\n"},
			want:  []string{"itoa 1.0.1: " + problemOtherSource, "ryu 1.0.23: " + problemOtherSource}},
		{name: "bundler, a gem after an empty line", command: "bundle install --deployment", files: map[string]string{"Gemfile": gemfile, "Gemfile.lock": rack + "\n    rake (13.1.0)\n"},
			want: []string{"rack 2.2.8", "rake 13.1.0"}},
		{name: "bundler, a gem without a version", command: "bundle install --deployment", files: map[string]string{"Gemfile": gemfile, "Gemfile.lock": rack + "    rake\n"},
			want: []string{"rack 2.2.8", "rake : " + problemUnparsed}},
		{name: "bundler, a registry gem in a local section", command: "bundle install --deployment",
			files: map[string]string{"Gemfile": gemfile, "Gemfile.lock": rack + "\nPATH\n  remote: .\n  specs:\n    rake (13.1.0)\n"}, want: []string{"rack 2.2.8", "rake "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("PATH", "")
			dir := t.TempDir()
			for name, body := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
			}

			require.ElementsMatch(t, tc.want, checkedPackages(t, tc.command, dir))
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

	pkgs, ok := InstallPackages("npm ci", dir, false)
	require.True(t, ok)
	rep := NewChecker(Config{Explainer: explainerFor(fw), DenyUnchecked: true}).CheckManager(t.Context(), pkgs, "npm")

	require.Equal(t, int32(120), calls.Load())
	require.Len(t, rep.Verdicts, 120)
	require.Equal(t, "dep-119", rep.Verdicts[0].Package.Name)
	require.Equal(t, StatusBlocked, rep.Verdicts[0].Status)
	require.Equal(t, StatusAllowed, rep.Verdicts[1].Status)
}

func TestLocalPackageQueries(t *testing.T) {
	dir := t.TempDir()
	for _, query := range []string{"npm --version", "npm run build", "npx --version", "pnpm --version", "pip list", "uv --version", "uvx --version", "yarn --version", "brew --version", "go env GOPATH", "go version", "go test ./..."} {
		packages, install := InstallPackages(query, dir, false)
		require.False(t, install, query)
		require.Empty(t, packages, query)
	}
}

func TestConstraintsSetTheCheckedVersion(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{name: "an exact constraint", files: map[string]string{"requirements.txt": "-c limits.txt\nFoo_bar\n", "limits.txt": "foo-bar==1.2.3\nother==9\n"}, want: []string{"Foo_bar 1.2.3 "}},
		{name: "the file of the constraint is also included", files: map[string]string{"requirements.txt": "-c limits.txt\n-r limits.txt\n", "limits.txt": "foo==1.2.3\n"}, want: []string{"foo 1.2.3 "}},
		{name: "the file is included before it is a constraint", files: map[string]string{"requirements.txt": "-r limits.txt\n-c limits.txt\n", "limits.txt": "foo==1.2.3\n"}, want: []string{"foo 1.2.3 "}},
		{name: "a constraint in an included file", files: map[string]string{"requirements.txt": "-r base.txt\nfoo\n", "base.txt": "-c limits.txt\n", "limits.txt": "foo==1.2.3\n"}, want: []string{"foo 1.2.3 "}},
		{name: "a constraint that is a range", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\nbar\n", "limits.txt": "foo<2\n"}, want: []string{"bar  ", "foo  " + problemNoVersion}},
		{name: "a constraint with an address", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\nbar\n", "limits.txt": "foo @ git+https://git.acme.test/foo@abc\n"}, want: []string{"bar  ", "foo  " + problemNoVersion}},
		{name: "a constraint with no name", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\n", "limits.txt": "git+https://git.acme.test/foo@abc\n"}, want: []string{"foo  " + problemNoVersion}},
		{name: "a constraint with a marker", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\n", "limits.txt": "foo==1.2.3; python_version < \"3.9\"\n"}, want: []string{"foo  " + problemNoVersion}},
		{name: "the same constraint two times", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\n", "limits.txt": "foo==1.2.3\nfoo[x]==1.2.3\n"}, want: []string{"foo 1.2.3 "}},
		{name: "two different constraints", files: map[string]string{"requirements.txt": "-c limits.txt\nfoo\n", "limits.txt": "foo==1.2.3\nfoo==1.2.4\n"}, want: []string{"foo  " + problemNoVersion}},
		{name: "a requirement with hashes", files: map[string]string{"requirements.txt": "foo==1.2.3 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"}, want: []string{"foo 1.2.3 "}},
		{name: "a constraint on the web", files: map[string]string{"requirements.txt": "-c https://example.test/limits.txt\nfoo\nbar==1.0\n"}, want: []string{"bar 1.0 ", "foo  " + problemNoVersion}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
			}

			pkgs, ok := InstallPackages("pip install -r requirements.txt", dir, false)

			require.True(t, ok)
			got := make([]string, len(pkgs))
			for i, p := range pkgs {
				got[i] = p.Name + " " + p.Version + " " + p.Problem
			}
			require.ElementsMatch(t, tt.want, got)
		})
	}
}
