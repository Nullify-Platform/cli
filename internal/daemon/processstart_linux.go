package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
)

var errProcessStat = errors.New("the process table has an unknown format")

// processStart names the start of the process pid: the boot of the system and
// the clock ticks since then. No other process with the same pid has the same
// start. A process that ended has none, also when its parent has not collected
// it yet.
func processStart(pid int) (string, error) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	if len(fields) < 20 {
		return "", errProcessStat
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return "", os.ErrProcessDone
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(boot)) + ":" + fields[19], nil
}
