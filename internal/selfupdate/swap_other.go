//go:build !windows

package selfupdate

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// swapExecutable renames the new binary over exe. A running process keeps
// the old file open, so it is safe to replace the binary that runs.
func swapExecutable(newPath, exe string) error {
	if err := os.Rename(newPath, exe); err != nil {
		return fmt.Errorf("replace %s: %w", exe, err)
	}
	return nil
}

// detach starts cmd in its own session, so the end of the terminal session
// or a Ctrl-C in it does not stop cmd.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
