//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func swapExecutable(newPath, exe string) error {
	old := fmt.Sprintf("%s.old-%d", exe, time.Now().UnixNano())
	if err := moveExecutable(exe, old); err != nil {
		return fmt.Errorf("move %s aside: %w", exe, err)
	}
	if err := moveExecutable(newPath, exe); err != nil {
		replaceErr := fmt.Errorf("replace %s: %w", exe, err)
		if err := moveExecutable(old, exe); err != nil {
			return errors.Join(replaceErr, fmt.Errorf("restore %s from %s: %w", exe, old, err))
		}
		return replaceErr
	}

	dir, base := filepath.Split(exe)
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		name := entry.Name()
		if name == filepath.Base(old) || !entry.Type().IsRegular() {
			continue
		}
		if name == base+".old" {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		prefix := base + ".old-"
		if len(name) > len(prefix) && name[:len(prefix)] == prefix {
			if _, err := strconv.ParseUint(name[len(prefix):], 10, 64); err == nil {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}
	return nil
}

// MoveFile refuses to overwrite a destination created during the swap.
func moveExecutable(from, to string) error {
	fromPath, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPath, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	const sharingViolation = syscall.Errno(32)
	for attempt := 0; ; attempt++ {
		err := syscall.MoveFile(fromPath, toPath)
		if !errors.Is(err, sharingViolation) || attempt == 10 {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

const (
	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
)

func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess,
		HideWindow:    true,
	}
}
