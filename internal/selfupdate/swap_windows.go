//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// swapExecutable moves exe to exe.old and the new binary to exe. Windows
// does not let a running binary be replaced, but it lets it be renamed. The
// exe.old of the update before is deleted first; the one this update leaves
// stays until the next update, because the running process holds it.
func swapExecutable(newPath, exe string) error {
	old := exe + ".old"
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", old, err)
	}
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
