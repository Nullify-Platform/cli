package agenthook_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/stretchr/testify/require"
)

func TestSessionsShareASecretThatTheirFilesDoNotHold(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "hook-sessions")
	open := func(dir, id string) *agenthook.Session {
		s, err := agenthook.OpenSession(dir, agenthook.ClaudeCode, agenthook.Call{SessionID: id})
		require.NoError(t, err)
		return s
	}
	first := open(dir, "a")
	hash := first.Private([]byte("hunter2024"))
	require.True(t, first.Report(hash))
	require.NoError(t, first.Save(time.Now()))

	require.False(t, open(dir, "a").Report(open(dir, "b").Private([]byte("hunter2024"))))
	require.NotEqual(t, hash, open(filepath.Join(t.TempDir(), "hook-sessions"), "a").Private([]byte("hunter2024")))
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, files, 1)
}

func TestSessionReplacesADamagedKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hook-sessions")
	require.NoError(t, os.WriteFile(dir+".key", nil, 0o600))
	call := agenthook.Call{SessionID: "a"}

	first, firstErr := agenthook.OpenSession(dir, agenthook.OpenCode, call)
	second, secondErr := agenthook.OpenSession(dir, agenthook.OpenCode, call)

	require.NoError(t, firstErr)
	require.NoError(t, secondErr)
	require.Equal(t, first.Private([]byte("x")), second.Private([]byte("x")))
}
