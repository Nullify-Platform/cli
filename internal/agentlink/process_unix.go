//go:build !windows

package agentlink

import (
	"os/exec"
	"syscall"
)

// containBrowser starts the browser in its own process group, so
// killBrowser ends every process it starts.
func containBrowser(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killBrowser ends the browser and every process in its group.
func killBrowser(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
