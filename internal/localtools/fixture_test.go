package localtools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/stretchr/testify/require"
)

// fixture declares a trusted project for one test row. Paths and contents may use {root} and {home}.
type fixture struct {
	files     map[string]string // relative to the project, or absolute with {home}
	modes     map[string]os.FileMode
	symlinks  map[string]string // link -> target
	ages      map[string]int    // seconds since the file was changed
	user      map[string][]string
	mode      permissions.Mode
	untrusted bool
	readOnly  bool
	goos      string
	// selfhosted runs the selfhosted tool; nil does not declare it.
	selfhosted SelfhostedRunner
	// browser runs the browser tools; nil does not declare them.
	browser Browser
	// processHost wraps shell commands; nil starts them directly.
	processHost func(path string, args []string) (string, []string, error)
}

type testEnv struct {
	root string
	home string
}

func (e testEnv) expand(s string) string {
	return strings.NewReplacer("{root}", e.root, "{home}", e.home).Replace(s)
}

func (e testEnv) path(p string) string {
	p = e.expand(p)
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(e.root, p)
}

func newTestExecutor(t *testing.T, f fixture) (*Executor, testEnv) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	root := filepath.Join(home, "work", "project")
	require.NoError(t, os.MkdirAll(root, 0o755))
	t.Setenv("HOME", home)
	env := testEnv{root: root, home: home}

	for p, content := range f.files {
		full := env.path(p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(env.expand(content)), 0o644))
	}
	for p, mode := range f.modes {
		require.NoError(t, os.Chmod(env.path(p), mode))
	}
	for link, target := range f.symlinks {
		require.NoError(t, os.MkdirAll(filepath.Dir(env.path(link)), 0o755))
		require.NoError(t, os.Symlink(env.expand(target), env.path(link)))
	}
	now := time.Now()
	for p, age := range f.ages {
		at := now.Add(-time.Duration(age) * time.Second)
		require.NoError(t, os.Chtimes(env.path(p), at, at))
	}
	if f.user != nil {
		data, err := json.Marshal(map[string]any{"permissions": f.user})
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll(filepath.Join(home, ".nullify"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(home, ".nullify", "settings.json"), data, 0o600))
	}
	if !f.untrusted {
		require.NoError(t, permissions.Trust(home, root))
	}

	goos := f.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	engine, err := permissions.Load(context.Background(), permissions.Options{
		Root: root, Cwd: root, Home: home, GOOS: goos, Mode: f.mode,
	})
	require.NoError(t, err)
	x := NewExecutor(engine, Env{Root: root, Cwd: root, Home: home, OS: goos, Arch: runtime.GOARCH, ReadOnly: f.readOnly,
		Selfhosted: f.selfhosted, Browser: f.browser, ProcessHost: f.processHost})
	x.BeginTurn("turn-1")
	return x, env
}

// scriptedAsker answers every prompt the same way and records the prompts.
type scriptedAsker struct {
	answer  Answer
	prompts []Prompt
	onAsk   func() // runs while the panel is open
}

func (a *scriptedAsker) Ask(ctx context.Context, p Prompt) (Answer, error) {
	a.prompts = append(a.prompts, p)
	if a.onAsk != nil {
		a.onAsk()
	}
	return a.answer, nil
}

// waitingAsker never answers; it returns when the context ends.
type waitingAsker struct{}

func (waitingAsker) Ask(ctx context.Context, _ Prompt) (Answer, error) {
	<-ctx.Done()
	return Answer{}, ctx.Err()
}

// step is one call in a test row. files are written before the call.
type step struct {
	tool  string
	input string
	files map[string]string
	want  Result
}

func runSteps(t *testing.T, x *Executor, env testEnv, asker Asker, steps []step) {
	t.Helper()
	for i, s := range steps {
		for p, content := range s.files {
			require.NoError(t, os.WriteFile(env.path(p), []byte(content), 0o644))
		}
		call := Call{ID: "call-" + string(rune('a'+i)), Name: s.tool, Input: json.RawMessage(env.expand(s.input))}

		got := x.Handle(context.Background(), call, asker, nil)

		want := s.want
		want.Output = env.expand(want.Output)
		want.Summary = env.expand(want.Summary)
		require.Equal(t, want, got, "step %d", i)
	}
}

func readFiles(t *testing.T, env testEnv, paths []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range paths {
		data, err := os.ReadFile(env.path(p))
		require.NoError(t, err)
		out[p] = string(data)
	}
	return out
}
