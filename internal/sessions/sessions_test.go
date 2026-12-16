package sessions

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRemoteOperations(t *testing.T) {
	var calls []string
	c := Client{Server: "user@builder", Err: io.Discard, run: func(ctx context.Context, exe string, args ...string) error {
		require.Equal(t, "ssh", exe)
		require.Equal(t, []string{"--", "user@builder"}, args[len(args)-3:len(args)-1])
		calls = append(calls, args[len(args)-1])
		if strings.HasPrefix(args[len(args)-1], "exec nullify session attach ") {
			require.Equal(t, []string{"-t", "-o", "ControlMaster=no", "-o", "ControlPath=none"}, args[:5])
			require.Contains(t, args, "ServerAliveInterval=10")
			require.Contains(t, args, "ServerAliveCountMax=3")
		} else {
			require.Equal(t, "-T", args[0])
			require.NotContains(t, args, "ControlPath=none")
		}
		if len(calls) == 2 {
			return exec.CommandContext(ctx, "sh", "-c", "exit 255").Run()
		}
		return nil
	}}
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	require.NoError(t, c.Do(t.Context(), Request{Action: "new", Name: "feature", Agent: "claude-code", Directory: "src/my demo"}))
	require.NoError(t, c.Do(t.Context(), Request{Action: "attach", Name: "feature"}))
	require.NoError(t, c.Do(t.Context(), Request{Action: "stop", Name: "feature"}))
	require.Equal(t, []string{
		"exec nullify session new feature --agent claude-code --dir 'src/my demo' --detach",
		"exec nullify session attach feature",
		"exec nullify session attach feature",
		"exec nullify session stop feature --yes",
	}, calls)
}

func TestRejectedBeforeExecution(t *testing.T) {
	c := Client{Server: "builder", run: func(context.Context, string, ...string) error { t.Fatal("unexpected execution"); return nil }}
	for _, r := range []Request{
		{Action: "attach", Name: "-option"}, {Action: "stop", Name: "foo;whoami"},
		{Action: "new", Name: "x", Directory: "project' --other", Agent: "codex"},
		{Action: "new", Name: "x", Directory: "$(pwd)", Agent: "codex"},
		{Action: "new", Name: "x", Directory: ".", Agent: "other"},
		{Action: "attach", Name: "foo\n"}, {Action: "other", Name: "x"},
	} {
		require.Error(t, c.Do(t.Context(), r))
	}
	for _, destination := range []string{"-V", "alice@-o", "user@host --option", "", "ssh://host", "one;two"} {
		c.Server = destination
		require.Error(t, c.Do(t.Context(), Request{Action: "list"}))
	}
}

func TestLocalTmux(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux unavailable")
	}
	dir, err := os.MkdirTemp("/tmp", "nf-session-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("TMUX_TMPDIR", dir)
	t.Setenv("HOME", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("NULLIFY_TOKEN", "fixture")
	t.Cleanup(func() { _ = exec.Command("tmux", "-L", "nullify-cli", "kill-server").Run() })
	require.NoError(t, os.WriteFile(filepath.Join(dir, "codex"), []byte("#!/bin/sh\n[ -z \"$NULLIFY_TOKEN\" ] && touch ready\nexec sleep 60\n"), 0700))
	var out strings.Builder
	c := Client{Server: "local", Out: &out, Err: io.Discard}
	require.NoError(t, c.Do(t.Context(), Request{Action: "list"}))
	require.Contains(t, out.String(), "No running sessions.")
	require.NoError(t, c.Do(t.Context(), Request{Action: "new", Name: "test", Agent: "codex", Directory: dir}))
	require.Eventually(t, func() bool { _, err := os.Stat(filepath.Join(dir, "ready")); return err == nil }, 5*time.Second, 50*time.Millisecond)
	require.NoError(t, c.Do(t.Context(), Request{Action: "list"}))
	require.Contains(t, out.String(), "test ")
	require.Error(t, c.Do(t.Context(), Request{Action: "stop", Name: "tes"}))
	require.NoError(t, c.Do(t.Context(), Request{Action: "stop", Name: "test"}))
}

func TestRetryOnlyInterruptedAttach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}
	for _, tc := range []struct {
		action string
		code   string
	}{
		{"list", "255"}, {"new", "255"}, {"stop", "255"}, {"attach", "1"}, {"attach", "255"},
	} {
		t.Run(tc.action+"-"+tc.code, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			count := 0
			c := Client{Server: "builder", Err: io.Discard, run: func(context.Context, string, ...string) error {
				count++
				cancel()
				return exec.Command("sh", "-c", "exit "+tc.code).Run()
			}}
			err := c.Do(ctx, Request{Action: tc.action, Name: "test", Agent: "codex", Directory: "."})
			require.Equal(t, 1, count)
			if tc.action == "attach" && tc.code == "255" {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit)
			}
		})
	}
}
