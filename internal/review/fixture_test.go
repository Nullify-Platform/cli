package review

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// plantedKey is an AWS access key id that the secrets scanner finds. It is not a real key.
const plantedKey = "AKIA" + "Q7RZ4XBN2LMKP3WD"

// envKey is a second fake key, in a file with a sensitive name.
const envKey = "AKIA" + "M3NB5VC7XZ2LKJHG"

const baseLock = `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.15"}}}`

// repoFixture is a git repository with a main branch and a feature branch checked out. branch files are committed on
// the feature branch, staged files are added to the index, and worktree files are written only.
type repoFixture struct {
	branch   map[string]string
	staged   map[string]string
	worktree map[string]string
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.email=dev@example.com", "-c", "user.name=Dev", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return string(out)
}

func putFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o644))
	}
}

func newRepo(t *testing.T, f repoFixture) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	gitCmd(t, dir, "init", "-q")
	putFiles(t, dir, map[string]string{
		"src/app.js":        "const express = require('express');\nconst app = express();\n\napp.get('/', (req, res) => res.send('ok'));\n\nmodule.exports = app;\n",
		"package-lock.json": baseLock,
		"README.md":         "app\n",
	})
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "base")
	gitCmd(t, dir, "checkout", "-q", "-b", "feature")

	if len(f.branch) > 0 {
		putFiles(t, dir, f.branch)
		gitCmd(t, dir, "add", "-A")
		gitCmd(t, dir, "commit", "-q", "-m", "feature")
	}
	if len(f.staged) > 0 {
		putFiles(t, dir, f.staged)
		gitCmd(t, dir, "add", "-A")
	}
	putFiles(t, dir, f.worktree)
	return dir
}

func resolveFixture(t *testing.T, f repoFixture, opts ScopeOptions) Scope {
	t.Helper()
	dir := newRepo(t, f)
	s, err := Resolve(context.Background(), dir, opts, nil)
	require.NoError(t, err)
	return s
}
