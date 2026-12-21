//go:build windows

package agentlink

import (
	"os/exec"
	"strconv"
)

func containBrowser(*exec.Cmd) {}

// killBrowser ends the browser and every process it started.
func killBrowser(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
}
