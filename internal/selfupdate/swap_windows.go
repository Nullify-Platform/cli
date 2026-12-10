//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// swapExecutable moves exe aside to a unique exe.old-<n> name and the new
// binary to exe. Windows does not let a running binary be replaced, but it
// lets it be renamed. Old binaries that no process runs any more are
// deleted first; one that still runs, such as a long MCP server, stays until
// a later update, and does not block this one.
func swapExecutable(newPath, exe string) error {
	if leftovers, err := filepath.Glob(exe + ".old*"); err == nil {
		for _, old := range leftovers {
			_ = os.Remove(old)
		}
	}

	old := fmt.Sprintf("%s.old-%d", exe, time.Now().UnixNano())
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("move %s aside: %w", exe, err)
	}
	if err := os.Rename(newPath, exe); err != nil {
		return errors.Join(fmt.Errorf("replace %s: %w", exe, err), os.Rename(old, exe))
	}
	return nil
}

const (
	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
	createNoWindow        = 0x08000000
)

// detach starts cmd with no console and in its own process group, so
// closing the console or a Ctrl-C in it does not stop cmd.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess | createNoWindow,
		HideWindow:    true,
	}
}
