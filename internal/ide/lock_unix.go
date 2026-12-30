//go:build !windows

package ide

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func checkDir(info fs.FileInfo) error {
	if err := checkOwner(info, ErrDirOwner); err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: mode %#o", ErrDirMode, info.Mode().Perm())
	}
	return nil
}

func checkFile(info fs.FileInfo) error {
	if err := checkOwner(info, ErrLockOwner); err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: mode %#o", ErrLockMode, info.Mode().Perm())
	}
	return nil
}

func checkOwner(info fs.FileInfo, sentinel error) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: unknown owner", sentinel)
	}
	if int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("%w: uid %d", sentinel, stat.Uid)
	}
	return nil
}

// ProcessAlive reports whether a process with the id pid runs on this machine.
func ProcessAlive(pid int) (bool, error) {
	if pid <= 0 {
		return false, nil
	}

	err := syscall.Kill(pid, 0)
	switch {
	case err == nil, errors.Is(err, syscall.EPERM):
		return true, nil
	case errors.Is(err, syscall.ESRCH):
		return false, nil
	}
	return false, err
}
