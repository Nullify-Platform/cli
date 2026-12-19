package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openPTY(cols, rows uint16) (*os.File, *os.File, error) {
	masterFd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open /dev/ptmx: %w", err)
	}

	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(masterFd), unix.TIOCPTYGRANT, 0); errno != 0 { //nolint:staticcheck // darwin PTY grant ioctl has no x/sys/unix wrapper
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("grantpt: %w", errno)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(masterFd), unix.TIOCPTYUNLK, 0); errno != 0 { //nolint:staticcheck // darwin PTY unlock ioctl has no x/sys/unix wrapper
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("unlockpt: %w", errno)
	}

	var nameBuf [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(masterFd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 { //nolint:staticcheck // darwin PTY name ioctl has no x/sys/unix wrapper
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("ptsname: %w", errno)
	}
	slaveName := unix.ByteSliceToString(nameBuf[:])

	slaveFd, err := unix.Open(slaveName, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		_ = unix.Close(masterFd)
		return nil, nil, fmt.Errorf("open pty slave %s: %w", slaveName, err)
	}

	master := os.NewFile(uintptr(masterFd), "/dev/ptmx")
	slave := os.NewFile(uintptr(slaveFd), slaveName)
	if cols > 0 && rows > 0 {
		_ = resizePTY(master, cols, rows)
	}
	return master, slave, nil
}

func resizePTY(f *os.File, cols, rows uint16) error {
	if f == nil {
		return ErrInvalidAction
	}
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: rows,
		Col: cols,
	})
}

func configurePTYCommand(cmd *exec.Cmd, slave *os.File) {
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
	}
}
