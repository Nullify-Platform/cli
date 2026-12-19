//go:build !linux && !darwin

package daemon

import (
	"os"
	"os/exec"
)

func openPTY(_, _ uint16) (*os.File, *os.File, error) {
	return nil, nil, ErrUnsupportedPlatform
}

func resizePTY(_ *os.File, _, _ uint16) error {
	return ErrUnsupportedPlatform
}

func configurePTYCommand(_ *exec.Cmd, _ *os.File) {}
