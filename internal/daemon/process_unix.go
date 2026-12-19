//go:build !windows

package daemon

import (
	"errors"
	"os/exec"
	"syscall"
	"time"
)

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func pauseProcessGroup(pid int) error {
	if pid <= 0 {
		return ErrInvalidAction
	}
	return syscall.Kill(-pid, syscall.SIGSTOP)
}

func resumeProcessGroup(pid int) error {
	if pid <= 0 {
		return ErrInvalidAction
	}
	return syscall.Kill(-pid, syscall.SIGCONT)
}

func terminateProcessGroup(pid int, force bool, grace time.Duration) error {
	if pid <= 0 {
		return nil
	}
	if force {
		err := syscall.Kill(-pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}

	if err := syscall.Kill(-pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	_ = syscall.Kill(-pid, syscall.SIGCONT)

	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !isProcessAlive(pid) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	err := syscall.Kill(-pid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func signalDaemonStop(pid int) error {
	if pid <= 0 {
		return ErrDaemonNotRunning
	}
	err := syscall.Kill(pid, syscall.SIGTERM)
	if errors.Is(err, syscall.ESRCH) {
		return ErrDaemonNotRunning
	}
	return err
}

func configureDetachedDaemon(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
