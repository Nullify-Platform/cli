package daemon

import (
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/nullify-platform/cli/internal/procports"
)

// startTree starts a shell with one sleeping child and returns the pids of
// the shell and of the child.
func startTree(t *testing.T) (int, int) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "sleep 30 & wait")
	require.ErrorIs(t, cmd.Start(), nil)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	var child []int
	require.Eventually(t, func() bool {
		child, _ = procports.Descendants(cmd.Process.Pid)
		return len(child) == 1
	}, 5*time.Second, 10*time.Millisecond)
	return cmd.Process.Pid, child[0]
}

func startTime(t *testing.T, pid int) unix.Timeval {
	t.Helper()
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	require.ErrorIs(t, err, nil)
	return p.Proc.P_starttime
}

type trackerResult struct {
	changed, live bool
	tracked       int
	killed        int
	failed        int
}

func TestTreeTrackerFollowsOnlyLiveProcesses(t *testing.T) {
	tests := []struct {
		name string
		act  func(t *testing.T, tr *treeTracker) trackerResult
		want trackerResult
	}{
		{name: "a tracker with no command does not look", act: func(_ *testing.T, tr *treeTracker) trackerResult {
			changed, live := tr.look()
			return trackerResult{changed: changed, live: live, tracked: len(tr.seen)}
		}, want: trackerResult{}},
		{name: "a child whose pid was tracked for an older process is tracked again", act: func(t *testing.T, tr *treeTracker) trackerResult {
			shell, child := startTree(t)
			tr.track(shell)
			tr.seen[int32(child)] = unix.Timeval{Sec: 1}
			changed, live := tr.look()
			require.Equal(t, startTime(t, child), tr.seen[int32(child)])
			return trackerResult{changed: changed, live: live, tracked: len(tr.seen)}
		}, want: trackerResult{changed: true, live: true, tracked: 2}},
		{name: "a command that ended is forgotten", act: func(t *testing.T, tr *treeTracker) trackerResult {
			cmd := exec.Command("/usr/bin/true")
			require.ErrorIs(t, cmd.Start(), nil)
			tr.track(cmd.Process.Pid)
			require.ErrorIs(t, cmd.Wait(), nil)
			changed, live := tr.look()
			return trackerResult{changed: changed, live: live, tracked: len(tr.seen)}
		}, want: trackerResult{changed: true}},
		{name: "a tracked tree is stopped", act: func(t *testing.T, tr *treeTracker) trackerResult {
			shell, _ := startTree(t)
			tr.track(shell)
			killed, failed := tr.kill()
			return trackerResult{killed: killed, failed: len(failed), tracked: len(tr.seen)}
		}, want: trackerResult{killed: 2, tracked: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.act(t, newTreeTracker()))
		})
	}
}
