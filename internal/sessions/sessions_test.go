package sessions

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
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

func TestRemoteBinShellQuoted(t *testing.T) {
	var remoteCmd string
	c := Client{
		Server:    "user@builder",
		RemoteBin: "/opt/bin/nullify;id'$(whoami)",
		Err:       io.Discard,
		run: func(_ context.Context, _ string, args ...string) error {
			remoteCmd = args[len(args)-1]
			return nil
		},
	}
	require.NoError(t, c.Do(t.Context(), Request{Action: "list"}))
	require.Equal(t, `exec '/opt/bin/nullify;id'\''$(whoami)' session list --output table`, remoteCmd)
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

func TestSSHAttachBackoffResetsAfterHealthyConnection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires sh")
	}

	var nowNano atomic.Int64
	nowNano.Store(time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC).UnixNano())
	advance := func(d time.Duration) { nowNano.Add(int64(d)) }

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var attempt int
	var sleeps []time.Duration

	c := Client{
		Server:          "user@builder",
		Err:             io.Discard,
		healthyDuration: 15 * time.Second,
		now:             func() time.Time { return time.Unix(0, nowNano.Load()) },
		sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			if len(sleeps) >= 5 {
				cancel()
				return context.Canceled
			}
			return nil
		},
		run: func(ctx context.Context, _ string, _ ...string) error {
			attempt++
			switch attempt {
			case 1, 2, 3:
				// Short disconnects (< 15s): backoff escalates 1s -> 2s -> 4s.
				advance(3 * time.Second)
			case 4:
				// Healthy connection (>= 15s): backoff must reset to 1s.
				advance(20 * time.Second)
			case 5:
				// Next quick disconnect grows from 1s -> 2s.
				advance(2 * time.Second)
			}
			return exec.CommandContext(ctx, "sh", "-c", "exit 255").Run()
		},
	}

	err := c.Do(ctx, Request{Action: "attach", Name: "feature"})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		1 * time.Second,
		2 * time.Second,
	}, sleeps)
}

func TestExpandedAgentsAndViaGateway(t *testing.T) {
	var calls []string
	c := Client{
		Server: "user@builder",
		Err:    io.Discard,
		run: func(_ context.Context, _ string, args ...string) error {
			calls = append(calls, args[len(args)-1])
			return nil
		},
	}

	for _, agent := range []string{"claude-code", "codex", "cursor-agent", "antigravity", "gateway"} {
		require.NoError(t, c.Do(t.Context(), Request{
			Action:     "new",
			Name:       "sess-" + agent,
			Agent:      agent,
			Directory:  ".",
			ViaGateway: true,
		}))
	}
	require.Len(t, calls, 5)
	for _, call := range calls {
		require.Contains(t, call, "--via-gateway")
	}
}

func TestDaemonTransportAutoSelectFromHostsRegistry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}

	baseDir, err := os.MkdirTemp("/tmp", "nf-sess-d-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })

	srv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	// Create fake "codex" app-server and "nullify" binaries on PATH so ViaGateway wrapping executes cleanly.
	binDir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(binDir, "codex"),
		[]byte("#!/bin/sh\nread -r l\necho '{\"id\":1,\"result\":{}}'\nread -r l\nread -r l\necho '{\"id\":2,\"result\":{\"thread\":{\"id\":\"thread-1\"}}}'\nsleep 30\n"),
		0o700,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(binDir, "nullify"),
		[]byte("#!/bin/sh\nif [ \"$1\" = \"gateway\" ] && [ \"$2\" = \"exec\" ]; then\n  shift 2\n  while [ $# -gt 0 ]; do\n    if [ \"$1\" = \"--\" ]; then shift; break; fi\n    shift\n  done\n  exec \"$@\"\nfi\nexec \"$@\"\n"),
		0o700,
	))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	store := remotehosts.NewStore(filepath.Join(t.TempDir(), "remote-hosts.json"))
	_, err = store.Add(remotehosts.HostConfig{
		Name:         "office2",
		SSH:          "dev@office2",
		Transport:    remotehosts.TransportDaemon,
		DefaultDir:   t.TempDir(),
		DefaultAgent: "codex",
	})
	require.NoError(t, err)

	var out bytes.Buffer
	c := Client{
		Server:       "office2",
		Hosts:        store,
		DaemonClient: daemon.NewLocalClient(srv.SocketPath(), baseDir),
		Out:          &out,
		Err:          io.Discard,
	}

	// Transport omitted -> auto-selects daemon from the registry, plus default dir & agent.
	require.NoError(t, c.Do(t.Context(), Request{Action: "new", Name: "work-1", ViaGateway: true}))
	require.Contains(t, out.String(), "Created daemon session work-1")

	out.Reset()
	require.NoError(t, c.Do(t.Context(), Request{Action: "list"}))
	require.Contains(t, out.String(), "work-1")

	require.NoError(t, c.Do(t.Context(), Request{Action: "stop", Name: "work-1"}))
}

func TestRemoteTmuxEnvAndTildeExpansion(t *testing.T) {
	store := remotehosts.NewStore(filepath.Join(t.TempDir(), "remote-hosts.json"))
	_, err := store.Add(remotehosts.HostConfig{
		Name:       "box",
		SSH:        "dev@box",
		Transport:  remotehosts.TransportTmux,
		DefaultDir: "~/my repo",
		Env: map[string]string{
			"FOO":           "bar baz",
			"NULLIFY_TOKEN": "must-not-leak",
		},
	})
	require.NoError(t, err)

	var remoteCmd string
	c := Client{
		Server: "box",
		Hosts:  store,
		Err:    io.Discard,
		run: func(_ context.Context, _ string, args ...string) error {
			remoteCmd = args[len(args)-1]
			return nil
		},
	}
	require.NoError(t, c.Do(t.Context(), Request{Action: "new", Name: "s1", Agent: "codex"}))
	require.Contains(t, remoteCmd, "exec env FOO='bar baz' nullify session new s1")
	require.NotContains(t, remoteCmd, "NULLIFY_TOKEN")
	require.Contains(t, remoteCmd, "--dir ~/'my repo'")

	if runtime.GOOS != "windows" {
		// Verify POSIX sh actually expands ~/'my repo' to $HOME/my repo.
		home := t.TempDir()
		cmd := exec.Command("/bin/sh", "-c", "printf '%s' "+quoteRemoteDir("~/my repo"))
		cmd.Env = []string{"HOME=" + home}
		out, err := cmd.Output()
		require.NoError(t, err)
		require.Equal(t, filepath.Join(home, "my repo"), string(out))
	}
}

func TestLocalGatewayWrappingAndGatewayAgentArgs(t *testing.T) {
	bin, extra, err := resolveLocalAgentBin("gateway")
	require.NoError(t, err)
	require.Equal(t, "nullify", bin)
	require.Equal(t, []string{"chat", "--backend", "gateway"}, extra)

	binDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "claude"), []byte("#!/bin/sh\n"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(binDir, "nullify"), []byte("#!/bin/sh\n"), 0o700))
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	var captured []string
	c := Client{
		Server:    "local",
		Transport: TransportTmux,
		Env:       map[string]string{"CUSTOM_KEY": "val"},
		run: func(_ context.Context, _ string, args ...string) error {
			captured = append([]string(nil), args...)
			return nil
		},
	}
	require.NoError(t, c.Do(t.Context(), Request{
		Action:     "new",
		Name:       "gw-local",
		Agent:      "claude-code",
		Directory:  t.TempDir(),
		ViaGateway: true,
	}))
	joined := strings.Join(captured, " ")
	require.Contains(t, joined, "gateway exec --provider anthropic -- claude")
	require.Contains(t, joined, "-e CUSTOM_KEY=val")
	require.NotContains(t, joined, "NULLIFY_AI_GATEWAY")
}

func TestDaemonAttachSanitizesOutputShowsApprovalAndNoStdinLeak(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	defer goleak.VerifyNone(t)

	baseDir, err := os.MkdirTemp("/tmp", "nf-sess-att-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })

	srv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()

	dc := daemon.NewLocalClient(srv.SocketPath(), baseDir)
	_, err = dc.CreateSession(t.Context(), daemon.CreateSessionRequest{
		ID:      "safe-1",
		Command: "/bin/sh",
		Args:    []string{"-c", `printf '\033]0;evil-title\007\033[31mred\033[0m\n'`},
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	// Open a pipe as stdin that stays open (never sends EOF) to verify no goroutine leak.
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()

	var outBuf, errBuf bytes.Buffer
	c := Client{
		Server:       "local",
		Transport:    TransportDaemon,
		DaemonClient: dc,
		In:           inR,
		Out:          &outBuf,
		Err:          &errBuf,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, c.Do(ctx, Request{Action: "attach", Name: "safe-1"}))

	// OSC title injection must be stripped while safe SGR color is preserved.
	require.NotContains(t, outBuf.String(), "evil-title")
	require.Contains(t, outBuf.String(), "\x1b[31mred\x1b[0m")
}
