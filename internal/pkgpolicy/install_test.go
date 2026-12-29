package pkgpolicy

import (
	"os"
	"path/filepath"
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

func TestLocalPackageQueries(t *testing.T) {
	dir := t.TempDir()
	for _, query := range []string{"npm --version", "npm run build", "npx --version", "pnpm --version", "pip list", "uv --version", "uvx --version", "yarn --version", "brew --version", "go env GOPATH", "go version", "go test ./..."} {
		packages, install := InstallPackages(query, dir, false)
		require.False(t, install, query)
		require.Empty(t, packages, query)
	}
}
