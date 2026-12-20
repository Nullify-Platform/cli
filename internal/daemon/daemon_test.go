package daemon

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestResumeAfter(t *testing.T) {
	tests := []struct {
		name   string
		cursor Cursor
		epochs []EpochStart
		want   uint64
	}{
		{
			name:   "zero cursor replays from beginning",
			cursor: Cursor{},
			epochs: []EpochStart{{Epoch: "ep1", FirstSeq: 1}},
			want:   0,
		},
		{
			name:   "same epoch with no newer epochs keeps cursor",
			cursor: Cursor{Epoch: "ep1", Seq: 10},
			epochs: []EpochStart{{Epoch: "ep1", FirstSeq: 1}},
			want:   10,
		},
		{
			name:   "unknown epoch replays everything",
			cursor: Cursor{Epoch: "gone", Seq: 10},
			epochs: []EpochStart{{Epoch: "ep1", FirstSeq: 1}},
			want:   0,
		},
		{
			name:   "clean restart after cursor preserves cursor",
			cursor: Cursor{Epoch: "ep1", Seq: 10},
			epochs: []EpochStart{
				{Epoch: "ep1", FirstSeq: 1},
				{Epoch: "ep2", FirstSeq: 11},
			},
			want: 10,
		},
		{
			name:   "crash rollback when later epoch reused unflushed seqs",
			cursor: Cursor{Epoch: "ep1", Seq: 15},
			epochs: []EpochStart{
				{Epoch: "ep1", FirstSeq: 1},
				{Epoch: "ep2", FirstSeq: 11},
			},
			want: 10,
		},
		{
			name:   "multi epoch rollback chooses smallest first_seq minus one",
			cursor: Cursor{Epoch: "ep1", Seq: 20},
			epochs: []EpochStart{
				{Epoch: "ep1", FirstSeq: 1},
				{Epoch: "ep2", FirstSeq: 16},
				{Epoch: "ep3", FirstSeq: 9},
				{Epoch: "ep4", FirstSeq: 14},
			},
			want: 8,
		},
		{
			name:   "later epoch starting at zero resets to zero",
			cursor: Cursor{Epoch: "ep1", Seq: 5},
			epochs: []EpochStart{
				{Epoch: "ep1", FirstSeq: 1},
				{Epoch: "ep2", FirstSeq: 0},
			},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResumeAfter(tt.cursor, tt.epochs)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCursorParseAndFormat(t *testing.T) {
	c, err := ParseCursor("")
	require.NoError(t, err)
	require.True(t, c.IsZero())
	require.Equal(t, "", c.String())

	c, err = ParseCursor("ep-1:42")
	require.NoError(t, err)
	require.Equal(t, Cursor{Epoch: "ep-1", Seq: 42}, c)
	require.Equal(t, "ep-1:42", c.String())

	for _, bad := range []string{":42", "ep:", "ep:abc", "no-colon"} {
		_, err := ParseCursor(bad)
		require.ErrorIs(t, err, ErrBadCursor, bad)
	}
}

func TestJournalPersistenceRingAndCrashRecovery(t *testing.T) {
	baseDir := t.TempDir()

	j, err := OpenJournal(baseDir, "sess-1", "ep1", 5)
	require.NoError(t, err)
	require.NoError(t, j.InitState(SessionInfo{
		ID:      "sess-1",
		Name:    "sess-1",
		Agent:   "custom",
		Status:  StatusRunning,
		WorkDir: baseDir,
	}))

	for i := 1; i <= 12; i++ {
		ev, aErr := j.Append(JournalEvent{
			Kind:   EventKindStdout,
			Stream: "stdout",
			Data:   fmt.Sprintf("msg-%d\n", i),
		})
		require.NoError(t, aErr)
		require.Equal(t, uint64(i), ev.Seq)
		require.Equal(t, "ep1", ev.Epoch)
	}

	// Verify private permissions on Unix.
	if runtime.GOOS != "windows" {
		dirInfo, sErr := os.Stat(filepath.Join(baseDir, "sessions", "sess-1"))
		require.NoError(t, sErr)
		require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

		evInfo, sErr := os.Stat(filepath.Join(baseDir, "sessions", "sess-1", "events.jsonl"))
		require.NoError(t, sErr)
		require.Equal(t, os.FileMode(0o600), evInfo.Mode().Perm())

		stInfo, sErr := os.Stat(filepath.Join(baseDir, "sessions", "sess-1", "state.json"))
		require.NoError(t, sErr)
		require.Equal(t, os.FileMode(0o600), stInfo.Mode().Perm())
	}

	// Ring buffer replay (recent cursor within last 5 events).
	resume, events, err := j.Replay(Cursor{Epoch: "ep1", Seq: 9})
	require.NoError(t, err)
	require.Equal(t, uint64(9), resume)
	require.Len(t, events, 3)
	require.Equal(t, uint64(10), events[0].Seq)
	require.Equal(t, uint64(12), events[2].Seq)

	// Disk fallback replay (older than ring buffer capacity).
	resume, events, err = j.Replay(Cursor{})
	require.NoError(t, err)
	require.Equal(t, uint64(0), resume)
	require.Len(t, events, 12)
	require.Equal(t, uint64(1), events[0].Seq)
	require.Equal(t, uint64(12), events[11].Seq)

	require.NoError(t, j.Close())

	// Simulate an unflushed partial trailing line from a power loss.
	evPath := filepath.Join(baseDir, "sessions", "sess-1", "events.jsonl")
	f, err := os.OpenFile(evPath, os.O_WRONLY|os.O_APPEND, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString(`{"epoch":"ep1","seq":13,"kind":"stdout","data":"truncated`)
	require.NoError(t, err)
	require.NoError(t, f.Close())

	// Reopen in a new epoch and append event 13.
	j2, err := OpenJournal(baseDir, "sess-1", "ep2", 5)
	require.NoError(t, err)
	defer func() { _ = j2.Close() }()

	ev13, err := j2.Append(JournalEvent{
		Kind:   EventKindStdout,
		Stream: "stdout",
		Data:   "recovered-13\n",
	})
	require.NoError(t, err)
	require.Equal(t, uint64(13), ev13.Seq)
	require.Equal(t, "ep2", ev13.Epoch)

	// Client believed it saw seq 14 in ep1 (before crash); ResumeAfter must roll back to 12.
	resume, events, err = j2.Replay(Cursor{Epoch: "ep1", Seq: 14})
	require.NoError(t, err)
	require.Equal(t, uint64(12), resume)
	require.Len(t, events, 1)
	require.Equal(t, uint64(13), events[0].Seq)
	require.Equal(t, "ep2", events[0].Epoch)
	require.Equal(t, "recovered-13\n", events[0].Data)
}

func TestServerUnixSocketRoundtrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket and sh tests require unix")
	}

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	// Socket permissions should be 0600.
	sockInfo, err := os.Stat(srv.SocketPath())
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), sockInfo.Mode().Perm())

	// Prepare a small git repository to test session.diff.
	workDir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", workDir}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	runGit("init")
	runGit("config", "user.email", "test@nullify.ai")
	runGit("config", "user.name", "Test")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("before\n"), 0o600))
	runGit("add", "hello.txt")
	runGit("commit", "-m", "initial")
	require.NoError(t, os.WriteFile(filepath.Join(workDir, "hello.txt"), []byte("after\n"), 0o600))

	client := NewLocalClient(srv.SocketPath(), baseDir)
	ctx := t.Context()

	hello, err := client.Hello(ctx)
	require.NoError(t, err)
	require.Equal(t, ProtocolName, hello.Protocol)
	require.Equal(t, srv.Epoch(), hello.Epoch)

	// Provide a stub nullify wrapper on PATH so ViaGateway=true exercises real
	// `nullify gateway exec --provider <provider> -- <cmd>` wrapping.
	stubDir := t.TempDir()
	stubNullify := filepath.Join(stubDir, "nullify")
	require.NoError(t, os.WriteFile(stubNullify, []byte("#!/bin/sh\nif [ \"$1\" = \"gateway\" ] && [ \"$2\" = \"exec\" ]; then\n  shift 2\n  while [ $# -gt 0 ]; do\n    if [ \"$1\" = \"--\" ]; then shift; break; fi\n    shift\n  done\n  exec \"$@\"\nfi\nexec \"$@\"\n"), 0o700))
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Start an interactive shell process that echoes stdin lines.
	info, err := client.CreateSession(ctx, CreateSessionRequest{
		ID:         "work-1",
		Name:       "work-1",
		Agent:      "custom",
		Command:    "/bin/sh",
		Args:       []string{"-c", "echo ready; while IFS= read -r line; do echo got:$line; done"},
		WorkDir:    workDir,
		ViaGateway: true,
	})
	require.NoError(t, err)
	require.Equal(t, "work-1", info.ID)
	require.Equal(t, StatusRunning, info.Status)
	require.True(t, info.ViaGateway)

	list, err := client.ListSessions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "work-1", list[0].ID)

	got, err := client.GetSession(ctx, "work-1")
	require.NoError(t, err)
	require.Equal(t, "work-1", got.ID)

	require.NoError(t, client.SendInput(ctx, "work-1", "hello-world"))
	require.NoError(t, client.SteerSession(ctx, "work-1", "focus-tests"))
	approveErr := client.ApproveSession(ctx, "work-1", ApproveRequest{
		ApprovalID: "appr-1",
		Decision:   "approved",
		Reason:     "looks good",
	})
	require.ErrorContains(t, approveErr, `has no open request "appr-1"`)

	// Pause and resume via SIGSTOP/SIGCONT.
	require.NoError(t, client.PauseSession(ctx, "work-1"))
	paused, err := client.GetSession(ctx, "work-1")
	require.NoError(t, err)
	require.Equal(t, StatusPaused, paused.Status)

	require.NoError(t, client.ResumeSession(ctx, "work-1"))
	resumed, err := client.GetSession(ctx, "work-1")
	require.NoError(t, err)
	require.Equal(t, StatusRunning, resumed.Status)

	// Diff against HEAD in workDir.
	diffResp, err := client.SessionDiff(ctx, "work-1")
	require.NoError(t, err)
	require.Contains(t, diffResp.Diff, "-before")
	require.Contains(t, diffResp.Diff, "+after")

	// Stop session and verify terminal state.
	require.NoError(t, client.StopSession(ctx, "work-1", false))
	stopped, err := client.GetSession(ctx, "work-1")
	require.NoError(t, err)
	require.Equal(t, StatusStopped, stopped.Status)

	// Verify status probe works.
	status, err := CheckStatus(ctx, baseDir)
	require.NoError(t, err)
	require.True(t, status.Running)
	require.Equal(t, 1, status.Sessions)
}

// flakyStdioTransport bridges through ServeStdio over pipes and allows tests
// to sever an active connection on demand, plus prepends an SSH banner preamble.
type flakyStdioTransport struct {
	socketPath string
	baseDir    string
	preamble   string

	mu        sync.Mutex
	dialCount int
	active    *pipePair
}

type pipePair struct {
	r         *io.PipeReader
	w         *io.PipeWriter
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func (p *pipePair) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipePair) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipePair) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		_ = p.w.Close()
		_ = p.r.Close()
	})
	return nil
}

func (f *flakyStdioTransport) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	f.mu.Lock()
	f.dialCount++
	f.mu.Unlock()

	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	if f.preamble != "" {
		go func() {
			_, _ = io.WriteString(serverW, f.preamble)
		}()
	}

	bridgeCtx, cancel := context.WithCancel(ctx)
	go func() {
		_ = ServeStdio(bridgeCtx, StdioOptions{
			SocketPath:        f.socketPath,
			BaseDir:           f.baseDir,
			AutoStart:         false,
			HeartbeatInterval: 2 * time.Second,
			HeartbeatTimeout:  6 * time.Second,
		}, serverR, serverW)
		_ = serverW.Close()
		_ = serverR.Close()
	}()

	pair := &pipePair{r: clientR, w: clientW, cancel: cancel}
	f.mu.Lock()
	f.active = pair
	f.mu.Unlock()
	return pair, nil
}

func (f *flakyStdioTransport) DropActive() {
	f.mu.Lock()
	p := f.active
	f.mu.Unlock()
	if p != nil {
		_ = p.Close()
	}
}

func (f *flakyStdioTransport) Dials() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dialCount
}

func (f *flakyStdioTransport) HostKey() string {
	return "ssh:fake@builder"
}

func TestSimulatedSSHDisconnectReconnectZeroLoss(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket and sh tests require unix")
	}

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	workDir := t.TempDir()
	// Emit 10 numbered lines, then read one line from stdin and echo it, then exit cleanly.
	script := `i=1; while [ $i -le 10 ]; do echo "item-$i"; sleep 0.03; i=$((i+1)); done; read -r msg; echo "echo:$msg"`
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "stream-1",
		Name:    "stream-1",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", script},
		WorkDir: workDir,
	})
	require.NoError(t, err)

	cs, err := NewCursorStore(baseDir)
	require.NoError(t, err)

	transport := &flakyStdioTransport{
		socketPath: srv.SocketPath(),
		baseDir:    baseDir,
		preamble:   "Welcome to Ubuntu 24.04 LTS\nLast login: Mon Dec 19\n",
	}

	var sleepMu sync.Mutex
	var recordedSleeps []time.Duration

	client := &Client{
		Transport:         transport,
		Cursors:           cs,
		InitialBackoff:    10 * time.Millisecond,
		MaxBackoff:        80 * time.Millisecond,
		HealthyThreshold:  15 * time.Second,
		HeartbeatInterval: 2 * time.Second,
		HeartbeatTimeout:  6 * time.Second,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleepMu.Lock()
			recordedSleeps = append(recordedSleeps, d)
			sleepMu.Unlock()
			time.Sleep(5 * time.Millisecond)
			return nil
		},
	}

	var (
		evMu       sync.Mutex
		seqs       []uint64
		stdoutBuf  bytes.Buffer
		dropped    atomic.Bool
		attachSess *AttachSession
	)

	attachSess = client.NewAttachSession("stream-1", AttachCallbacks{
		StopOnExit: true,
		OnEvent: func(ev JournalEvent) {
			evMu.Lock()
			seqs = append(seqs, ev.Seq)
			if ev.Kind == EventKindStdout {
				stdoutBuf.WriteString(ev.Data)
			}
			gotItem3 := strings.Contains(stdoutBuf.String(), "item-3")
			evMu.Unlock()

			// Simulate SSH disconnect mid-stream right after receiving item-3,
			// and queue an offline prompt while disconnected.
			if gotItem3 && dropped.CompareAndSwap(false, true) {
				transport.DropActive()
				_ = attachSess.QueueSend("offline-prompt")
			}
		},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	require.NoError(t, attachSess.Run(ctx))

	require.GreaterOrEqual(t, transport.Dials(), 2, "expected reconnect after simulated SSH drop")
	sleepMu.Lock()
	require.NotEmpty(t, recordedSleeps)
	sleepMu.Unlock()

	evMu.Lock()
	output := stdoutBuf.String()
	gotSeqs := append([]uint64(nil), seqs...)
	evMu.Unlock()

	// Every numbered line 1..10 plus the echoed offline prompt must arrive exactly once.
	for i := 1; i <= 10; i++ {
		token := fmt.Sprintf("item-%d\n", i)
		require.Equal(t, 1, strings.Count(output, token), "expected %q exactly once in:\n%s", token, output)
	}
	require.Contains(t, output, "echo:offline-prompt")

	// Sequence numbers must be strictly monotonically increasing with no duplicates.
	for i := 1; i < len(gotSeqs); i++ {
		require.Greater(t, gotSeqs[i], gotSeqs[i-1], "duplicate or out-of-order seqs: %v", gotSeqs)
	}

	// Verify local cursor cache file was persisted with the final cursor.
	loaded, err := cs.Load(transport.HostKey(), "stream-1")
	require.NoError(t, err)
	require.Equal(t, srv.Epoch(), loaded.Epoch)
	require.Equal(t, gotSeqs[len(gotSeqs)-1], loaded.Seq)
}

func TestAttachBackoffResetsAfterHealthyConnection(t *testing.T) {
	var currentTime atomic.Int64
	start := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	currentTime.Store(start.UnixNano())

	advance := func(d time.Duration) {
		currentTime.Add(int64(d))
	}

	baseDir := shortTempDir(t)
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}

	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "hb-1",
		Name:    "hb-1",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30"},
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	transport := &flakyStdioTransport{socketPath: srv.SocketPath(), baseDir: baseDir}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var sleeps []time.Duration
	var attempt atomic.Int32

	client := &Client{
		Transport:        transport,
		InitialBackoff:   1 * time.Second,
		MaxBackoff:       20 * time.Second,
		HealthyThreshold: 15 * time.Second,
		Now:              func() time.Time { return time.Unix(0, currentTime.Load()) },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			if len(sleeps) >= 4 {
				cancel()
				return context.Canceled
			}
			return nil
		},
	}

	as := client.NewAttachSession("hb-1", AttachCallbacks{
		OnAttached: func(_ AttachResponse) {
			n := attempt.Add(1)
			switch n {
			case 1, 2:
				// Quick disconnects (<15s): backoff grows 1s -> 2s.
				advance(2 * time.Second)
			case 3:
				// Healthy connection (>=15s): backoff must reset to 1s.
				advance(20 * time.Second)
			case 4:
				// Quick disconnect again: backoff grows from 1s -> 2s.
				advance(1 * time.Second)
			}
			go transport.DropActive()
		},
	})

	err = as.Run(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []time.Duration{
		1 * time.Second,
		2 * time.Second,
		1 * time.Second,
		2 * time.Second,
	}, sleeps)
}

func TestStdioAutoStartAndHeartbeat(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}

	baseDir := shortTempDir(t)
	var srv *Server
	var started atomic.Bool

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- ServeStdio(ctx, StdioOptions{
			BaseDir:           baseDir,
			AutoStart:         true,
			HeartbeatInterval: 30 * time.Millisecond,
			HeartbeatTimeout:  90 * time.Millisecond,
			StartDaemon: func(_ context.Context) error {
				started.Store(true)
				var err error
				srv, err = NewServer(ServerOptions{BaseDir: baseDir})
				if err != nil {
					return err
				}
				return srv.Start()
			},
		}, inR, outW)
	}()

	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		if srv != nil {
			_ = srv.Stop()
		}
	})

	writer := NewWriter(inW)
	reader := NewReader(outR, MaxLine)

	// Send hello and ping, verify auto-start worked and pong arrives.
	req, err := NewRequest("1", TypeHello, "", HelloRequest{Protocol: ProtocolName})
	require.NoError(t, err)
	require.NoError(t, writer.Write(req))

	var gotHello bool
	for !gotHello {
		env, rErr := reader.Next()
		require.NoError(t, rErr)
		if env.Type == TypeOK && env.ID == "1" {
			gotHello = true
		}
	}
	require.True(t, started.Load())

	// Send ping, expect pong.
	require.NoError(t, writer.Write(Envelope{V: ProtocolVersion, ID: "p1", Type: TypePing}))
	for {
		env, rErr := reader.Next()
		require.NoError(t, rErr)
		if env.Type == TypePong && env.ID == "p1" {
			break
		}
	}

	// Stop writing from client and let heartbeat timeout fire.
	go func() {
		_, _ = io.Copy(io.Discard, outR)
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrHeartbeatTimeout)
	case <-time.After(3 * time.Second):
		t.Fatal("expected ServeStdio to return ErrHeartbeatTimeout")
	}
}

func TestServiceInstallRenderAndWrite(t *testing.T) {
	home := t.TempDir()

	// Linux systemd unit.
	var ran [][]string
	res, err := InstallService(t.Context(), ServiceInstallOptions{
		BinaryPath: "/usr/local/bin/nullify",
		BaseDir:    filepath.Join(home, ".nullify", "daemon"),
		HomeDir:    home,
		GOOS:       "linux",
		Enable:     true,
		RunCommand: func(_ context.Context, name string, args ...string) error {
			ran = append(ran, append([]string{name}, args...))
			return nil
		},
	})
	require.NoError(t, err)
	require.True(t, res.Written)
	require.True(t, res.Enabled)
	require.True(t, res.LingerEnabled)
	require.Equal(t, filepath.Join(home, ".config", "systemd", "user", "nullify-daemon.service"), res.Path)
	require.Contains(t, res.Content, `ExecStart="/usr/local/bin/nullify" daemon serve --dir "`+filepath.Join(home, ".nullify", "daemon")+`"`)
	require.Len(t, ran, 3)
	require.Equal(t, "loginctl", ran[2][0])
	require.Equal(t, "enable-linger", ran[2][1])
	_, err = os.Stat(res.Path)
	require.NoError(t, err)

	// macOS launchd plist (dry run) and never falls back to /tmp/nullify-daemon.
	macRes, err := InstallService(t.Context(), ServiceInstallOptions{
		BinaryPath: "/opt/homebrew/bin/nullify",
		BaseDir:    filepath.Join(home, ".nullify", "daemon"),
		HomeDir:    home,
		GOOS:       "darwin",
		DryRun:     true,
	})
	require.NoError(t, err)
	require.False(t, macRes.Written)
	require.Equal(t, filepath.Join(home, "Library", "LaunchAgents", "ai.nullify.daemon.plist"), macRes.Path)
	require.Contains(t, macRes.Content, "<string>ai.nullify.daemon</string>")
	require.Contains(t, macRes.Content, "<string>/opt/homebrew/bin/nullify</string>")
	require.NotContains(t, macRes.Content, "/tmp/nullify-daemon")
	require.NotContains(t, RenderLaunchdPlist("/opt/homebrew/bin/nullify", ""), "/tmp/nullify-daemon")

	// macOS launchctl prefers bootstrap/bootout.
	var macRan [][]string
	macEnabled, err := InstallService(t.Context(), ServiceInstallOptions{
		BinaryPath: "/opt/homebrew/bin/nullify",
		BaseDir:    filepath.Join(home, ".nullify", "daemon"),
		HomeDir:    home,
		GOOS:       "darwin",
		Enable:     true,
		RunCommand: func(_ context.Context, name string, args ...string) error {
			macRan = append(macRan, append([]string{name}, args...))
			return nil
		},
	})
	require.NoError(t, err)
	require.True(t, macEnabled.Enabled)
	require.Len(t, macRan, 2)
	require.Equal(t, "bootout", macRan[0][1])
	require.Equal(t, "bootstrap", macRan[1][1])

	// Unsupported OS.
	_, err = InstallService(t.Context(), ServiceInstallOptions{
		BinaryPath: "nullify.exe",
		HomeDir:    home,
		GOOS:       "windows",
	})
	require.ErrorIs(t, err, ErrUnsupportedPlatform)
}

func TestSSHTransportArgs(t *testing.T) {
	tr := SSHStdioTransport{
		Destination: "dev@office2",
		RemoteBin:   "/usr/local/bin/nullify",
	}
	args := tr.SSHArgs()
	require.Equal(t, "-T", args[0])
	require.Contains(t, args, "BatchMode=yes")
	require.Contains(t, args, "ControlMaster=no")
	require.Contains(t, args, "ServerAliveInterval=10")
	require.Contains(t, args, "ServerAliveCountMax=3")
	require.Equal(t, []string{"--", "dev@office2", "'/usr/local/bin/nullify' daemon serve --stdio"}, args[len(args)-3:])

	trInject := SSHStdioTransport{
		Destination: "dev@office2",
		RemoteBin:   "/opt/bin/nullify;id'$(whoami)",
		BaseDir:     "/tmp/dir'with space",
	}
	injArgs := trInject.SSHArgs()
	require.Equal(t, `'/opt/bin/nullify;id'\''$(whoami)' daemon serve --stdio --dir '/tmp/dir'\''with space'`, injArgs[len(injArgs)-1])
}

func TestRenderSystemdUnitValidationAndEscaping(t *testing.T) {
	unit, err := RenderSystemdUnit(`/opt/my "bin"/100%\nullify`, `/var/lib/my "dir"/50%\data`)
	require.NoError(t, err)
	require.Contains(t, unit, `ExecStart="/opt/my \"bin\"/100%%\\nullify" daemon serve --dir "/var/lib/my \"dir\"/50%%\\data"`)

	for _, bad := range []string{
		"/usr/bin/nullify\nExecStartPost=/bin/evil",
		"/usr/bin/nullify\rExecStartPost=/bin/evil",
		"/usr/bin/nullify\x00evil",
	} {
		_, err := RenderSystemdUnit(bad, "/tmp/daemon")
		require.ErrorIs(t, err, ErrInvalidServicePath)

		_, err = RenderSystemdUnit("/usr/bin/nullify", bad)
		require.ErrorIs(t, err, ErrInvalidServicePath)

		_, err = InstallService(t.Context(), ServiceInstallOptions{
			BinaryPath: bad,
			HomeDir:    t.TempDir(),
			GOOS:       "linux",
			DryRun:     true,
		})
		require.ErrorIs(t, err, ErrInvalidServicePath)
	}
}

func TestBuildSessionEnvStripsNullifyAndDeduplicates(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"NULLIFY_TOKEN=secret1",
		"nullify_api_key=secret2",
		"Nullify_Refresh_Token=secret3",
		"FOO=old",
		"FOO=older",
		"KEEP=1",
	}
	got := buildSessionEnv(base, map[string]string{
		"FOO": "new",
		"BAR": "baz",
	})

	envMap := make(map[string]int, len(got))
	values := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		require.True(t, ok)
		envMap[k]++
		values[k] = v
	}

	require.NotContains(t, values, "NULLIFY_TOKEN")
	require.NotContains(t, values, "nullify_api_key")
	require.NotContains(t, values, "Nullify_Refresh_Token")
	require.NotContains(t, values, "NULLIFY_AI_GATEWAY")
	require.Equal(t, "new", values["FOO"])
	require.Equal(t, 1, envMap["FOO"])
	require.Equal(t, "baz", values["BAR"])
	require.Equal(t, "1", values["KEEP"])
	require.Equal(t, "/usr/bin", values["PATH"])
}

func TestServerCreateSessionAfterStopAndSocketDirPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}

	baseDir := shortTempDir(t)
	sockParent := shortTempDir(t)
	require.NoError(t, os.Chmod(sockParent, 0o755))
	sockPath := filepath.Join(sockParent, "daemon.sock")

	srv, err := NewServer(ServerOptions{BaseDir: baseDir, SocketPath: sockPath})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	dirInfo, err := os.Stat(sockParent)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm())

	// Verify inherited NULLIFY_* secrets do not leak into child session env.
	t.Setenv("NULLIFY_TOKEN", "top-secret-token")
	t.Setenv("nullify_secret_key", "lower-secret")
	workDir := t.TempDir()
	outFile := filepath.Join(workDir, "env.txt")
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "env-check",
		Name:    "env-check",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", "env > " + shellQuote(outFile)},
		WorkDir: workDir,
		Prompt:  "hello-prompt",
	})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		info, gErr := srv.GetSession("env-check")
		return gErr == nil && info.Status == StatusCompleted
	}, 5*time.Second, 20*time.Millisecond)
	envBytes, err := os.ReadFile(outFile)
	require.NoError(t, err)
	require.NotContains(t, string(envBytes), "top-secret-token")
	require.NotContains(t, string(envBytes), "lower-secret")

	// Verify SessionDiff uses gitsafe and ignores poisoned diff.external.
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		out, gErr := cmd.CombinedOutput()
		require.NoError(t, gErr, string(out))
	}
	runGit("init")
	runGit("config", "user.email", "test@nullify.ai")
	runGit("config", "user.name", "Test")
	require.NoError(t, os.WriteFile(filepath.Join(gitDir, "f.txt"), []byte("a\n"), 0o600))
	runGit("add", "f.txt")
	runGit("commit", "-m", "init")
	require.NoError(t, os.WriteFile(filepath.Join(gitDir, "f.txt"), []byte("b\n"), 0o600))
	pwnFile := filepath.Join(gitDir, "pwned")
	runGit("config", "diff.external", "sh -c 'touch "+pwnFile+"'")

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "diff-safe",
		Name:    "diff-safe",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30"},
		WorkDir: gitDir,
	})
	require.NoError(t, err)
	diffResp, err := srv.SessionDiff("diff-safe")
	require.NoError(t, err)
	require.Contains(t, diffResp.Diff, "+b")
	require.NoFileExists(t, pwnFile)

	require.NoError(t, srv.Stop())

	// CreateSession after Stop must return ErrServerClosed.
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "after-stop",
		Name:    "after-stop",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", "echo hi"},
		WorkDir: workDir,
	})
	require.ErrorIs(t, err, ErrServerClosed)
}

func TestSlowConsumerErrorFrameAndReconnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir, RingCapacity: 1024})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "burst-1",
		Name:    "burst-1",
		Agent:   "custom",
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30"},
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	sess, err := srv.lookupSession("burst-1")
	require.NoError(t, err)

	// Dial raw Unix socket, attach, wait for replay.done, then stop reading while
	// flooding > subscriberBufferSize events so the server detects slow consumer.
	tr := LocalSocketTransport{SocketPath: srv.SocketPath()}
	conn, err := tr.Dial(t.Context())
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	w := NewWriter(conn)
	r := NewReader(conn, MaxLine)

	attEnv, err := NewRequest("a1", MethodSessionAttach, "burst-1", AttachRequest{})
	require.NoError(t, err)
	require.NoError(t, w.Write(attEnv))

	for {
		env, rErr := r.Next()
		require.NoError(t, rErr)
		if env.Type == TypeReplayDone {
			break
		}
	}

	// Pause reading on conn while appending enough large events (>1.5 MiB) to fill
	// both the kernel Unix socket send buffer (up to ~208 KiB on Linux) and sub.ch
	// so the server reliably detects the slow consumer on every OS.
	pad := strings.Repeat("x", 4096)
	overflowed := false
	for i := 0; i < subscriberBufferSize+512; i++ {
		_, aErr := sess.appendAndBroadcast(JournalEvent{
			Kind:   EventKindStdout,
			Stream: "stdout",
			Data:   fmt.Sprintf("line-%d-%s\n", i, pad),
		})
		require.NoError(t, aErr)
		sess.mu.Lock()
		nSubs := len(sess.subs)
		sess.mu.Unlock()
		if nSubs == 0 {
			overflowed = true
			break
		}
	}
	require.True(t, overflowed, "expected subscriber to overflow and detach")

	if deadlineConn, ok := conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		require.NoError(t, deadlineConn.SetReadDeadline(time.Now().Add(10*time.Second)))
	}

	// Drain frames until we receive the slow_consumer error frame followed by EOF.
	var gotSlowConsumer bool
	for {
		env, rErr := r.Next()
		if rErr != nil {
			break
		}
		if env.Type == TypeError && env.Error != nil && env.Error.Code == "slow_consumer" {
			gotSlowConsumer = true
		}
	}
	require.True(t, gotSlowConsumer, "expected typed slow_consumer error frame before disconnect")
}

func TestServeStdioNoGoroutineLeak(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	defer goleak.VerifyNone(t)

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer func() {
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
	}()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeStdio(ctx, StdioOptions{
			SocketPath:        srv.SocketPath(),
			BaseDir:           baseDir,
			AutoStart:         false,
			HeartbeatInterval: 2 * time.Second,
			HeartbeatTimeout:  6 * time.Second,
		}, inR, outW)
	}()

	// Send hello and read OK so we know ServeStdio is running and blocked on stdin.
	w := NewWriter(inW)
	r := NewReader(outR, MaxLine)
	req, err := NewRequest("1", TypeHello, "", HelloRequest{Protocol: ProtocolName})
	require.NoError(t, err)
	require.NoError(t, w.Write(req))
	env, err := r.Next()
	require.NoError(t, err)
	require.Equal(t, TypeOK, env.Type)

	// Cancel context while stdin pipe writer is STILL open and blocked.
	cancel()
	select {
	case sErr := <-done:
		require.NoError(t, sErr)
	case <-time.After(3 * time.Second):
		t.Fatal("ServeStdio did not exit after context cancellation")
	}
}

type blockingHandshakeTransport struct {
	closed atomic.Bool
}

func (b *blockingHandshakeTransport) Dial(_ context.Context) (io.ReadWriteCloser, error) {
	r, w := io.Pipe()
	return &blockingHandshakeStream{r: r, w: w, closed: &b.closed}, nil
}

func (b *blockingHandshakeTransport) HostKey() string { return "blocking" }

type blockingHandshakeStream struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	closed *atomic.Bool
}

func (s *blockingHandshakeStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *blockingHandshakeStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *blockingHandshakeStream) Close() error {
	s.closed.Store(true)
	_ = s.w.Close()
	return s.r.Close()
}

func TestDialAndHandshakeCancellation(t *testing.T) {
	defer goleak.VerifyNone(t)

	tr := &blockingHandshakeTransport{}
	client := &Client{Transport: tr}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	_, err := client.Hello(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.True(t, tr.closed.Load())
}

// shortTempDir creates a short temporary directory under /tmp so macOS Unix
// socket paths never exceed the 104-byte sun_path limit.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nf-d-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestHandshakeSkipsPingBeforeHelloOK(t *testing.T) {
	clientR, serverW := io.Pipe()
	serverR, clientW := io.Pipe()

	var gotPong atomic.Bool
	go func() {
		defer func() {
			_ = serverW.Close()
			_ = serverR.Close()
		}()
		r := NewReader(serverR, MaxLine)
		w := NewWriter(serverW)

		req, err := r.Next()
		if err != nil {
			return
		}
		_, _ = io.WriteString(serverW, "MOTD banner line\n")
		_ = w.Write(Envelope{V: ProtocolVersion, ID: "hb-1", Type: TypePing})
		pong, err := r.Next()
		if err == nil && pong.Type == TypePong && pong.ID == "hb-1" {
			gotPong.Store(true)
		}
		okEnv, _ := NewOK(req.ID, HelloResponse{
			Protocol:  ProtocolName,
			DaemonPID: 9999,
			Epoch:     "ep-ping-test",
		})
		_ = w.Write(okEnv)
	}()

	tr := &singleStreamTransport{stream: &rwPair{r: clientR, w: clientW}}
	c := &Client{Transport: tr}
	hello, err := c.Hello(t.Context())
	require.NoError(t, err)
	require.True(t, gotPong.Load())
	require.Equal(t, "ep-ping-test", hello.Epoch)
	require.Equal(t, 9999, hello.DaemonPID)
}

type singleStreamTransport struct {
	stream io.ReadWriteCloser
}

func (s *singleStreamTransport) Dial(context.Context) (io.ReadWriteCloser, error) {
	return s.stream, nil
}
func (s *singleStreamTransport) HostKey() string { return "single" }

type rwPair struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *rwPair) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *rwPair) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *rwPair) Close() error {
	_ = p.w.Close()
	return p.r.Close()
}

func TestSessionIDReuseRejectedAndMaxSessionsEnforced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir, MaxSessions: 2})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	workDir := t.TempDir()
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "reuse-1",
		Command: "/bin/sh",
		Args:    []string{"-c", "echo done"},
		WorkDir: workDir,
	})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		info, gErr := srv.GetSession("reuse-1")
		return gErr == nil && info.Status == StatusCompleted
	}, 5*time.Second, 20*time.Millisecond)

	// Reusing an existing stopped/completed session ID must fail with ErrSessionExists.
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "reuse-1",
		Command: "/bin/sh",
		Args:    []string{"-c", "echo again"},
		WorkDir: workDir,
	})
	require.ErrorIs(t, err, ErrSessionExists)

	// MaxSessions=2 caps active concurrent sessions.
	for _, id := range []string{"active-1", "active-2"} {
		_, err = srv.CreateSession(CreateSessionRequest{
			ID:      id,
			Command: "/bin/sh",
			Args:    []string{"-c", "sleep 30"},
			WorkDir: workDir,
		})
		require.NoError(t, err)
	}
	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "active-3",
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30"},
		WorkDir: workDir,
	})
	require.ErrorIs(t, err, ErrTooManySessions)
}

func TestLargeDiffTruncatedAndFitsWireLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	gitDir := t.TempDir()
	runGit := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		out, gErr := cmd.CombinedOutput()
		require.NoError(t, gErr, string(out))
	}
	runGit("init")
	runGit("config", "user.email", "test@nullify.ai")
	runGit("config", "user.name", "Test")
	require.NoError(t, os.WriteFile(filepath.Join(gitDir, "big.txt"), []byte("start\n"), 0o600))
	runGit("add", "big.txt")
	runGit("commit", "-m", "init")
	// Write >1.2 MiB change so raw diff exceeds MaxLine.
	bigContent := strings.Repeat("0123456789abcdef0123456789abcdef\n", 40000)
	require.NoError(t, os.WriteFile(filepath.Join(gitDir, "big.txt"), []byte(bigContent), 0o600))

	client := NewLocalClient(srv.SocketPath(), baseDir)
	_, err = client.CreateSession(t.Context(), CreateSessionRequest{
		ID:      "big-diff",
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 30"},
		WorkDir: gitDir,
	})
	require.NoError(t, err)

	diffResp, err := client.SessionDiff(t.Context(), "big-diff")
	require.NoError(t, err)
	require.True(t, diffResp.Truncated)
	require.Contains(t, diffResp.Diff, "[diff truncated:")
	require.Less(t, len(diffResp.Diff), MaxLine)
}

func TestJournalRedactsSecretsAndStreamsLargeStartup(t *testing.T) {
	baseDir := t.TempDir()
	j, err := OpenJournal(baseDir, "redact-1", "ep1", 32)
	require.NoError(t, err)

	secret := "ghp_1234567890abcdef1234567890abcdef1234"
	ev, err := j.Append(JournalEvent{
		Kind:   EventKindStdout,
		Stream: "stdout",
		Data:   "token=" + secret + "\n",
	})
	require.NoError(t, err)
	require.NotContains(t, ev.Data, secret)
	require.Contains(t, ev.Data, "[secret withheld:")
	require.NoError(t, j.Close())

	raw, err := os.ReadFile(filepath.Join(baseDir, "sessions", "redact-1", "events.jsonl"))
	require.NoError(t, err)
	require.NotContains(t, string(raw), secret)
	require.Contains(t, string(raw), "[secret withheld:")
}

func TestPTYSpawnResizeSignalAndTildeWorkDir(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("PTY test requires linux or darwin")
	}

	home := t.TempDir()
	subDir := filepath.Join(home, "proj")
	require.NoError(t, os.MkdirAll(subDir, 0o700))
	t.Setenv("HOME", home)

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	c := NewLocalClient(srv.SocketPath(), baseDir)
	ctx := t.Context()

	info, err := c.CreateSession(ctx, CreateSessionRequest{
		ID:      "pty-1",
		Command: "/bin/sh",
		Args:    []string{"-c", `trap 'echo caught-int; exit 0' INT; echo pty-ready; while sleep 0.05; do :; done`},
		WorkDir: "~/proj",
		PTY:     true,
		Cols:    100,
		Rows:    30,
	})
	require.NoError(t, err)
	require.Equal(t, subDir, info.WorkDir)

	require.NoError(t, c.ResizeSession(ctx, "pty-1", 120, 40))

	// Wait briefly for trap to install, then forward SIGINT.
	require.Eventually(t, func() bool {
		_, evs, rErr := srv.sessions["pty-1"].journal.Replay(Cursor{})
		if rErr != nil {
			return false
		}
		for _, ev := range evs {
			if strings.Contains(ev.Data, "pty-ready") {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)

	require.NoError(t, c.SignalSession(ctx, "pty-1", "SIGINT"))

	require.Eventually(t, func() bool {
		got, gErr := c.GetSession(ctx, "pty-1")
		return gErr == nil && got.Status == StatusCompleted
	}, 5*time.Second, 20*time.Millisecond)
}

func TestAttachUnaryCommandErrorDoesNotDisconnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { _ = srv.Stop() })

	_, err = srv.CreateSession(CreateSessionRequest{
		ID:      "cmderr-1",
		Command: "/bin/sh",
		Args:    []string{"-c", "echo first; read -r line; echo ok:$line"},
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	tr := &flakyStdioTransport{socketPath: srv.SocketPath(), baseDir: baseDir}
	c := &Client{Transport: tr}

	var (
		cmdErrCount atomic.Int32
		disconnects atomic.Int32
		gotEcho     atomic.Bool
		as          *AttachSession
	)
	as = c.NewAttachSession("cmderr-1", AttachCallbacks{
		StopOnExit: true,
		OnReplayDone: func(_ uint64) {
			// Invalid approval decision produces a unary TypeError; must NOT drop the stream.
			_ = as.QueueApprove(ApproveRequest{ApprovalID: "a1", Decision: "invalid"})
			_ = as.QueueSend("after-error")
		},
		OnCommandError: func(method string, err error) {
			if method == MethodSessionApprove && err != nil {
				cmdErrCount.Add(1)
			}
		},
		OnDisconnect: func(_ error, _ time.Duration) {
			disconnects.Add(1)
		},
		OnEvent: func(ev JournalEvent) {
			if strings.Contains(ev.Data, "ok:after-error") {
				gotEcho.Store(true)
			}
		},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, as.Run(ctx))
	require.Equal(t, int32(1), cmdErrCount.Load())
	require.Equal(t, int32(0), disconnects.Load())
	require.Equal(t, 1, tr.Dials())
	require.True(t, gotEcho.Load())
}

func TestSessionMuxAndPersistentPoolSingleDial(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test requires unix")
	}
	defer goleak.VerifyNone(t)

	baseDir := shortTempDir(t)
	srv, err := NewServer(ServerOptions{BaseDir: baseDir})
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()

	tr := &flakyStdioTransport{socketPath: srv.SocketPath(), baseDir: baseDir}
	c := &Client{Transport: tr, Persistent: true}
	defer func() { _ = c.Close() }()

	ctx := t.Context()
	_, err = c.CreateSession(ctx, CreateSessionRequest{
		ID:      "mux-1",
		Command: "/bin/sh",
		Args:    []string{"-c", "while read -r line; do echo $line; done"},
		WorkDir: t.TempDir(),
	})
	require.NoError(t, err)

	for i := 0; i < 5; i++ {
		sessions, lErr := c.ListSessions(ctx)
		require.NoError(t, lErr)
		require.Len(t, sessions, 1)
		_, gErr := c.GetSession(ctx, "mux-1")
		require.NoError(t, gErr)
		require.NoError(t, c.SendInput(ctx, "mux-1", fmt.Sprintf("msg-%d", i)))
	}
	require.Equal(t, 1, tr.Dials(), "persistent client must reuse one connection across repeated RPCs")
	require.NoError(t, c.StopSession(ctx, "mux-1", false))
}

func TestResolveAgentCommandViaGatewayAndGatewayAgent(t *testing.T) {
	srv := &Server{nullifyBin: "/usr/local/bin/nullify"}

	prog, args, label, err := srv.resolveAgentCommand(CreateSessionRequest{
		Agent:      "claude-code",
		Args:       []string{"--verbose"},
		ViaGateway: true,
	})
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/nullify", prog)
	require.Equal(t, []string{"gateway", "exec", "--provider", "anthropic", "--", "claude", "--verbose"}, args)
	require.Equal(t, "claude-code", label)

	prog, args, label, err = srv.resolveAgentCommand(CreateSessionRequest{
		Agent: "gateway",
		Args:  []string{"--model", "claude"},
	})
	require.NoError(t, err)
	require.Equal(t, "/usr/local/bin/nullify", prog)
	require.Equal(t, []string{"chat", "--backend", "gateway", "--model", "claude"}, args)
	require.Equal(t, "gateway", label)
}

func TestPrepareSocketNeverChmodsSharedSystemDirs(t *testing.T) {
	require.True(t, isSharedSystemDir("/tmp"))
	require.True(t, isSharedSystemDir("/"))
	require.True(t, isSharedSystemDir(os.TempDir()))
	require.False(t, isSharedSystemDir(t.TempDir()))
}
