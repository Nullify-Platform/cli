//go:build !windows

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const crashingDaemonEnv = "NULLIFY_TEST_CRASHING_DAEMON"

// strays is an agent that starts a child in its own process group, as an MCP
// server does, and writes the pid of the child to the file that $1 names.
const strays = `set -m; sleep 300 & echo $! > "$1.new"; mv "$1.new" "$1"; `

func strayPID(t *testing.T, file string) int {
	t.Helper()
	pid := 0
	require.Eventually(t, func() bool {
		raw, _ := os.ReadFile(file)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		return pid > 0
	}, 10*time.Second, 10*time.Millisecond)
	return pid
}

func TestAnAgentLeavesNoProcess(t *testing.T) {
	tests := []struct {
		name string
		then string
		end  func(*agentProcess)
	}{
		{name: "the agent ends by itself", then: "exit 3", end: func(*agentProcess) {}},
		{name: "the session stops the agent", then: "wait", end: (*agentProcess).Kill},
	}
	for _, tt := range tests {
		for _, terminal := range []bool{false, true} {
			t.Run(tt.name+" with terminal "+strconv.FormatBool(terminal), func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "pid")
				p, err := startAgentProcess([]string{os.Args[0], "daemon"}, processSpec{
					argv: []string{"/bin/bash", "-c", strays + tt.then, "agent", file}, dir: t.TempDir(), env: os.Environ(), terminal: terminal,
				})
				require.NoError(t, err)
				pid := strayPID(t, file)

				tt.end(p)
				_, err = p.Wait()

				require.ErrorIs(t, err, errAgentExit)
				require.Eventually(t, func() bool { return !isProcessAlive(pid) }, 10*time.Second, 10*time.Millisecond)
			})
		}
	}
}

// TestCrashingDaemon plays a daemon that is killed while its agent runs. It
// runs only as a child of TestACrashOfTheDaemonLeavesNoProcess.
func TestCrashingDaemon(t *testing.T) {
	file := os.Getenv(crashingDaemonEnv)
	if file == "" {
		t.Skip("runs only as the daemon that crashes")
	}
	_, err := startAgentProcess([]string{os.Args[0], "daemon"}, processSpec{
		argv: []string{"/bin/bash", "-c", strays + "wait", "agent", file}, dir: t.TempDir(), env: os.Environ(),
	})
	require.NoError(t, err)
	time.Sleep(time.Minute)
}

func TestACrashOfTheDaemonLeavesNoProcess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrashingDaemon$")
	cmd.Env = append(os.Environ(), crashingDaemonEnv+"="+file)
	require.NoError(t, cmd.Start())
	pid := strayPID(t, file)

	require.NoError(t, cmd.Process.Kill())
	_ = cmd.Wait()

	require.Eventually(t, func() bool { return !isProcessAlive(pid) }, 10*time.Second, 10*time.Millisecond)
}

// A daemon that was killed leaves its agents where nothing ends them with it.
// The next daemon keeps such a session, and never takes a later process with
// the same id for the agent.
func TestARestartKeepsOnlyTheAgentThatRuns(t *testing.T) {
	tests := []struct {
		name       string
		change     func(info *SessionInfo)
		wantStatus string
	}{
		{name: "the agent runs", change: func(*SessionInfo) {}, wantStatus: StatusRunning},
		{name: "another process has its id", change: func(info *SessionInfo) { info.PIDStart = "1" }, wantStatus: StatusStopped},
		{name: "the start is not known", change: func(info *SessionInfo) { info.PIDStart = "" }, wantStatus: StatusStopped},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeClaude(t)
			base := shortTempDir(t)
			first, err := NewServer(ServerOptions{BaseDir: base})
			require.NoError(t, err)
			require.NoError(t, first.Start())
			startAgentSession(t, first, "work-1")
			require.NoError(t, first.Stop())
			agent := exec.Command("sleep", "300")
			agent.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			require.NoError(t, agent.Start())
			ended := make(chan error, 1)
			go func() { ended <- agent.Wait() }()
			t.Cleanup(func() { _ = agent.Process.Kill() })
			sess, err := first.lookupSession("work-1")
			require.NoError(t, err)
			require.NoError(t, sess.journal.UpdateInfo(func(info *SessionInfo) {
				info.Status = StatusRunning
				info.setPID(agent.Process.Pid)
				info.AwaitsMessage = new(true)
				tt.change(info)
			}))

			second, err := NewServer(ServerOptions{BaseDir: base})
			require.NoError(t, err)
			require.NoError(t, second.Start())
			t.Cleanup(func() { _ = second.Stop() })
			info, err := second.GetSession("work-1")
			require.NoError(t, err)
			require.Equal(t, tt.wantStatus, info.Status)
			require.Nil(t, info.AwaitsMessage)
			require.NoError(t, second.StopSession("work-1", false))

			info, err = second.GetSession("work-1")
			require.NoError(t, err)
			require.Equal(t, StatusStopped, info.Status)
			require.Zero(t, info.PID)
			require.Equal(t, tt.wantStatus == StatusRunning, len(ended) == 1)
		})
	}
}
