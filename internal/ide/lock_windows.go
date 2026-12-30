//go:build windows

package ide

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

const errorInvalidParameter = syscall.Errno(87)

func checkDir(fs.FileInfo) error {
	return nil
}

func checkFile(fs.FileInfo) error {
	return nil
}

// ProcessAlive reports whether a process with the id pid runs on this machine.
func ProcessAlive(pid int) (bool, error) {
	if pid <= 0 {
		return false, nil
	}

	process, err := os.FindProcess(pid)
	if errors.Is(err, errorInvalidParameter) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, process.Release()
}
