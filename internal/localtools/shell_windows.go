//go:build windows

package localtools

import (
	"context"
	"os/exec"
)

// shellLabel names the shell in the tool description. The shell tool is not declared on Windows.
func shellLabel() string {
	return "PowerShell"
}

func shellCommand(context.Context, string) (*exec.Cmd, error) {
	return nil, ErrShellUnsupported
}

func stopProcessGroup(*exec.Cmd) {}

func exitSignal(*exec.ExitError) (string, bool) {
	return "", false
}
