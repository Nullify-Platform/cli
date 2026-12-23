//go:build windows

package daemon

import (
	"os"
	"os/exec"
	"time"
)

func configureProcessGroup(_ *exec.Cmd) {}

const pauseSupported = false

func pauseProcessGroup(_ int) error {
	return ErrUnsupportedPlatform
}

func resumeProcessGroup(_ int) error {
	return ErrUnsupportedPlatform
}

func terminateProcessGroup(pid int, _ bool, _ time.Duration) error {
	if pid <= 0 {
		return nil
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return nil
	}
	return proc.Kill()
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	_, err := os.FindProcess(pid)
	return err == nil
}

func signalDaemonStop(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return ErrDaemonNotRunning
	}
	return proc.Kill()
}

func configureDetachedDaemon(_ *exec.Cmd) {}

func sendProcessGroupSignal(_ int, _ string) error {
	return ErrUnsupportedPlatform
}
