//go:build !windows

package localtools

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// shellPath returns bash when it is installed, else /bin/sh.
func shellPath() string {
	for _, p := range []string{"/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash", "/opt/homebrew/bin/bash"} {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return "/bin/sh"
}

// shellLabel names the shell in the tool description.
func shellLabel() string {
	if shellPath() == "/bin/sh" {
		return "/bin/sh"
	}
	return "bash"
}

// shellCommand returns a command that runs script in a new session, so it has no controlling terminal and cannot
// read from or write to the user's terminal. The new session also makes a new process group with the same ID as
// the shell process. Cancel stops the whole group.
func shellCommand(ctx context.Context, script string) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, shellPath(), "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = shellKillDelay
	return cmd, nil
}

// stopProcessGroup kills every process that is left in the command's group, such as background jobs.
func stopProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

// exitSignal returns the name of the signal that stopped the command, if a signal stopped it.
func exitSignal(exitErr *exec.ExitError) (string, bool) {
	if exitErr == nil {
		return "", false
	}
	ws, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return "", false
	}
	return fmt.Sprintf("signal %d (%s)", int(ws.Signal()), ws.Signal()), true
}
