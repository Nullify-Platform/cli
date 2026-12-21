package permissions

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fixture declares a home folder and a project folder for one test row. Paths in files, dirs, symlinks, rules and
// commands may use {home} and {root}.
type fixture struct {
	files    map[string]string // path relative to the project, or under {home}/
	dirs     []string
	symlinks map[string]string // link path -> target
	user     map[string][]string
	project  map[string][]string
	local    map[string][]string
	userRaw  string
	mode     Mode
	goos     string
	env      map[string]string // environment variables; paths may use {home} and {root}
	scope    string            // Options.Scope; may use {home} and {root}
}

type fixtureEnv struct {
	home string
	root string
}

func (fx fixtureEnv) expand(s string) string {
	return strings.NewReplacer("{home}", fx.home, "{root}", fx.root).Replace(s)
}

func (fx fixtureEnv) abs(p string) string {
	p = fx.expand(p)
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(fx.root, p)
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func settingsJSON(t *testing.T, lists map[string][]string, root string) string {
	t.Helper()
	perms := map[string]any{}
	for k, v := range lists {
		perms[k] = v
	}
	body := map[string]any{"permissions": perms}
	if root != "" {
		body["root"] = root
	}
	data, err := json.Marshal(body)
	require.NoError(t, err)
	return string(data)
}

func expandAll(fx fixtureEnv, lists map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range lists {
		for _, s := range v {
			out[k] = append(out[k], fx.expand(s))
		}
	}
	return out
}

// hermeticEnv clears the environment variables that make the engine read files outside the fixture.
var hermeticEnv = map[string]string{
	"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "", "GIT_CONFIG_GLOBAL": "", "GIT_CONFIG_COUNT": "",
	"XDG_CONFIG_HOME": "", "RIPGREP_CONFIG_PATH": "", "GIT_CONFIG_PARAMETERS": "", "GIT_ASKPASS": "", "SSH_ASKPASS": "",
	"GIT_SSH": "", "GIT_SSH_COMMAND": "",
}

// newFixture creates the folders and files of f and returns them. HOME is set to the fixture's home folder, the
// variables in hermeticEnv are cleared, and the variables of f are set.
func newFixture(t *testing.T, f fixture) fixtureEnv {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	root := filepath.Join(home, "src", "project")
	require.NoError(t, os.MkdirAll(root, 0o755))
	t.Setenv("HOME", home)
	fx := fixtureEnv{home: home, root: root}
	for k, v := range hermeticEnv {
		t.Setenv(k, v)
	}
	for k, v := range f.env {
		t.Setenv(k, fx.expand(v))
	}

	for p, content := range f.files {
		writeTestFile(t, fx.abs(p), fx.expand(content))
	}
	for _, d := range f.dirs {
		require.NoError(t, os.MkdirAll(fx.abs(d), 0o755))
	}
	for link, target := range f.symlinks {
		require.NoError(t, os.MkdirAll(filepath.Dir(fx.abs(link)), 0o755))
		require.NoError(t, os.Symlink(fx.expand(target), fx.abs(link)))
	}
	if f.user != nil {
		writeTestFile(t, userSettingsPath(home), settingsJSON(t, expandAll(fx, f.user), ""))
	}
	if f.userRaw != "" {
		writeTestFile(t, userSettingsPath(home), f.userRaw)
	}
	if f.project != nil {
		writeTestFile(t, projectSettingsPath(root), settingsJSON(t, expandAll(fx, f.project), ""))
	}
	if f.local != nil {
		writeTestFile(t, filepath.Join(localSettingsDir(home, root), "settings.json"),
			settingsJSON(t, expandAll(fx, f.local), root))
	}
	return fx
}

func loadFixture(t *testing.T, f fixture) (*Engine, fixtureEnv) {
	t.Helper()
	fx := newFixture(t, f)
	goos := f.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	e, err := Load(context.Background(), Options{Root: fx.root, Scope: fx.expand(f.scope), Cwd: fx.root, Home: fx.home, GOOS: goos, Mode: f.mode})
	require.NoError(t, err)
	return e, fx
}

// access builds the Access for a path the way the local tools do.
func (fx fixtureEnv) access(t *testing.T, p string, write bool) Access {
	t.Helper()
	abs := fx.abs(p)
	resolved, err := ResolvePath(abs)
	if err != nil {
		resolved = ""
	}
	return Access{Requested: abs, Resolved: resolved, Write: write}
}

func ruleText(r *Rule) string {
	if r == nil {
		return ""
	}
	return r.String()
}

func suggestionLabels(d Decision) []string {
	var out []string
	for _, s := range d.Suggestions {
		out = append(out, s.Label)
	}
	return out
}
