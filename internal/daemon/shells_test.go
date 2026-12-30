//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// screen is what one stream of a shell shows.
type screen struct {
	mu    sync.Mutex
	text  string
	ended int
}

func (s *screen) emit(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text += string(p)
}

func (s *screen) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended++
}

func (s *screen) waitFor(t *testing.T, text string) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return strings.Contains(s.text, text)
	}, 10*time.Second, 10*time.Millisecond, "the shell never showed %q", text)
}

func (s *screen) waitForEnd(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.ended == 1
	}, 10*time.Second, 10*time.Millisecond, "the shell did not end")
}

func testShells(t *testing.T) (*shells, string) {
	t.Helper()
	t.Setenv(processHostTestEnv, "1")
	t.Setenv("SHELL", "/bin/sh")
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	s := newShells([]string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--"}, dir, append(os.Environ(), "PS1=> "))
	t.Cleanup(s.Close)
	return s, dir
}

func openShell(t *testing.T, s *shells, userID, n string) (*screen, agentlink.EndableSource) {
	t.Helper()
	view := &screen{}
	src, err := s.Open(shellKey{userID: userID, n: n}, view.emit, view.end)
	require.NoError(t, err)
	return view, src.(agentlink.EndableSource)
}

func typeIn(t *testing.T, src agentlink.StreamSource, line string) {
	t.Helper()
	require.NoError(t, src.Input(agentwire.Actor{}, []byte(line+"\n")))
}

func TestShellRunsInTheWorkingDirectoryOnItsOwnTerminal(t *testing.T) {
	s, dir := testShells(t)
	view, src := openShell(t, s, "user-1", "1")
	require.NoError(t, src.Resize(101, 41))
	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "the working directory", line: "pwd", want: dir},
		{name: "a controlling terminal of the size that the viewer set", line: "stty size </dev/tty", want: "41 101"},
		{name: "a command that Ctrl-C stops", line: "sleep 60\x03\necho after=$((40+2))", want: "after=42"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			typeIn(t, src, tt.line)
			view.waitFor(t, tt.want)
		})
	}
}

func TestShellOutlivesItsViewUntilItEnds(t *testing.T) {
	tests := []struct {
		name string
		end  func(t *testing.T, s *shells, src agentlink.EndableSource)
	}{
		{name: "the person types exit", end: func(t *testing.T, _ *shells, src agentlink.EndableSource) { typeIn(t, src, "exit") }},
		{name: "the person types exit while a job keeps the terminal open", end: func(t *testing.T, _ *shells, src agentlink.EndableSource) {
			typeIn(t, src, "nohup sleep 300 & exit")
		}},
		{name: "the person closes the shell", end: func(_ *testing.T, _ *shells, src agentlink.EndableSource) { src.End() }},
		{name: "the shell ignores the hangup", end: func(t *testing.T, _ *shells, src agentlink.EndableSource) {
			typeIn(t, src, "trap '' HUP; echo trapped=$((1+1))")
			time.Sleep(300 * time.Millisecond)
			src.End()
		}},
		{name: "the session ends", end: func(_ *testing.T, s *shells, _ agentlink.EndableSource) { s.Close() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := testShells(t)
			first, src := openShell(t, s, "user-1", "1")
			typeIn(t, src, "echo kept=$((20+3))")
			first.waitFor(t, "kept=23")
			src.Close()

			again, second := openShell(t, s, "user-1", "1")
			again.waitFor(t, "kept=23")
			tt.end(t, s, second)

			again.waitForEnd(t)
			require.Equal(t, 0, first.ended)
			s.mu.Lock()
			defer s.mu.Unlock()
			require.Empty(t, s.running)
		})
	}
}

func TestShellShowsItsOutputAgainWithoutQueries(t *testing.T) {
	s, _ := testShells(t)
	first, src := openShell(t, s, "user-1", "1")
	typeIn(t, src, `printf 'red:\033[31mx\033[0m query:\033[c\033[6n\033]11;?\007 end=%s' $((40+2))`)
	first.waitFor(t, "end=42")
	src.Close()

	again, second := openShell(t, s, "user-1", "1")
	require.NoError(t, second.Resize(80, 24))

	again.waitFor(t, "red:\x1b[31mx\x1b[0m query: end=42")
}

// Nothing that a shell started runs on after the session, also not a process
// that left the group and the terminal of the shell.
func TestShellsLeaveNoProcessAfterTheSession(t *testing.T) {
	s, dir := testShells(t)
	view, src := openShell(t, s, "user-1", "1")
	typeIn(t, src, fmt.Sprintf("%s -test.run='^TestProcessHostProcess$' -- detach; nohup sleep 300 >/dev/null 2>&1 & echo $! > %s; echo started=$((2*3))", os.Args[0], filepath.Join(dir, "pid")))
	view.waitFor(t, "started=6")
	var pid int
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(filepath.Join(dir, "pid"))
		_, scanErr := fmt.Sscan(string(raw), &pid)
		return err == nil && scanErr == nil
	}, 5*time.Second, 10*time.Millisecond)
	host := s.PID()

	s.Close()

	view.waitForEnd(t)
	for _, p := range []int{pid, host} {
		require.Eventually(t, func() bool { return syscall.Kill(p, 0) != nil }, 10*time.Second, 20*time.Millisecond, "process %d still runs", p)
	}
	_, err := s.Open(shellKey{userID: "user-1", n: "2"}, view.emit, view.end)
	require.ErrorIs(t, err, errShellsClosed)
}

// The end of a terminal ends what runs in it, and nothing that left it before.
func TestTheEndOfAShellEndsItsProcesses(t *testing.T) {
	tests := []struct {
		name, line string
		end        func(t *testing.T, src agentlink.EndableSource)
		wantRuns   bool
	}{
		{name: "a job in the background", line: "nohup {self} listen > port 2>/dev/null &", end: endShell},
		{name: "a job in the background after the shell exits", line: "nohup {self} listen > port 2>/dev/null &", end: exitShell},
		{name: "a process with its own session under a command that runs", line: "{self} supervise > port", end: endShell},
		{name: "a daemon", line: "{self} detach > left; mv left port", end: endShell, wantRuns: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, dir := testShells(t)
			view, src := openShell(t, s, "user-1", "1")
			typeIn(t, src, strings.ReplaceAll(tt.line, "{self}", os.Args[0]+" -test.run='^TestProcessHostProcess$' --"))
			var port int
			require.Eventually(t, func() bool {
				raw, err := os.ReadFile(filepath.Join(dir, "port"))
				_, scanErr := fmt.Sscanln(string(raw), &port)
				return err == nil && scanErr == nil
			}, 10*time.Second, 10*time.Millisecond)

			tt.end(t, src)
			view.waitForEnd(t)

			runs := func() bool {
				conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				return err == nil && conn.Close() == nil
			}
			require.Eventually(t, func() bool { return runs() == tt.wantRuns }, 5*time.Second, 20*time.Millisecond)
			require.Never(t, func() bool { return runs() != tt.wantRuns }, 500*time.Millisecond, 50*time.Millisecond)
		})
	}
}

func endShell(_ *testing.T, src agentlink.EndableSource) { src.End() }

func exitShell(t *testing.T, src agentlink.EndableSource) { typeIn(t, src, "exit; exit") }

func TestShellsAreCapped(t *testing.T) {
	s, _ := testShells(t)
	open := func(userID string, n int) error {
		view := &screen{}
		_, err := s.Open(shellKey{userID: userID, n: fmt.Sprint(n)}, view.emit, view.end)
		return err
	}
	for n := range agentwire.MaxShellsPerPerson {
		require.NoError(t, open("user-1", n+1))
		require.NoError(t, open("user-2", n+1))
	}
	tests := []struct {
		name    string
		userID  string
		n       int
		wantErr error
	}{
		{name: "one more of a person", userID: "user-1", n: agentwire.MaxShellsPerPerson + 1, wantErr: agentlink.ErrTooManyStreams},
		{name: "one more of the session", userID: "user-3", n: 1, wantErr: agentlink.ErrTooManyStreams},
		{name: "a shell that runs", userID: "user-1", n: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, open(tt.userID, tt.n), tt.wantErr)
		})
	}
}

func TestShellsKeepTheOrderInWhichTheyOpened(t *testing.T) {
	s, _ := testShells(t)
	want := []string{"3", "1", "2"}
	for _, n := range want {
		view := &screen{}
		_, err := s.Open(shellKey{userID: "user-1", n: n}, view.emit, view.end)
		require.NoError(t, err)
	}

	got := []string{}
	for _, tab := range s.List("user-1") {
		got = append(got, tab.Target)
	}

	require.Equal(t, want, got)
}

// Only a sandbox host opens a shell or the files of a session, whatever the
// link asks for.
func TestLinkHostSharesItsWorkspaceOnlyInASandbox(t *testing.T) {
	tests := []struct {
		name      string
		workspace bool
		localID   string
		wantErr   error
		wantOffer []bool
	}{
		{name: "a sandbox", workspace: true, localID: "work-1", wantOffer: []bool{true}},
		{name: "a session of the sandbox that does not exist", workspace: true, localID: "work-2", wantErr: ErrSessionNotFound, wantOffer: []bool{true}},
		{name: "a laptop or a server", localID: "work-1", wantErr: ErrNoWorkspace, wantOffer: []bool{false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClaude(t)
			srv, host, _ := newLinkTestServer(t)
			t.Setenv(processHostTestEnv, "1")
			srv.self = []string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--"}
			host.workspace = tt.workspace
			_, err := srv.CreateSession(CreateSessionRequest{ID: "work-1", Agent: "claude-code", WorkDir: t.TempDir()})
			require.NoError(t, err)

			_, shellErr := host.OpenShell(t.Context(), tt.localID, "user-1", "1", func([]byte) {}, func() {})
			_, filesErr := host.OpenFiles(t.Context(), tt.localID, func(string, []byte) {}, func() {})

			require.ErrorIs(t, shellErr, tt.wantErr)
			require.ErrorIs(t, filesErr, tt.wantErr)
			var offered []bool
			for _, s := range host.Sessions() {
				offered = append(offered, s.Workspace)
			}
			require.Equal(t, tt.wantOffer, offered)
		})
	}
}

func TestRemoteMachineShellIsPrivateToTheStarter(t *testing.T) {
	fakeClaude(t)
	srv, host, _ := newLinkTestServer(t)
	t.Setenv(processHostTestEnv, "1")
	srv.self = []string{os.Args[0], "-test.run=^TestProcessHostProcess$", "--"}
	_, err := srv.CreateSession(CreateSessionRequest{ID: "work-1", Agent: "claude-code", WorkDir: t.TempDir(), shellOwner: "owner"})
	require.NoError(t, err)
	for _, viewer := range []string{"", "driver"} {
		_, err = host.OpenShell(t.Context(), "work-1", viewer, "1", func([]byte) {}, func() {})
		require.ErrorIs(t, err, ErrNoWorkspace)
	}
	_, err = host.OpenFiles(t.Context(), "work-1", func(string, []byte) {}, func() {})
	require.ErrorIs(t, err, ErrNoWorkspace)
	for _, target := range []string{"1", "2"} {
		_, err = host.OpenShell(t.Context(), "work-1", "owner", target, func([]byte) {}, func() {})
		require.NoError(t, err)
	}
}
