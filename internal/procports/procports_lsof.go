//go:build !linux && !windows

package procports

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

const supported = true

// tree returns root and every process under it. The ps process that lists
// them is not one of them.
func tree(root int) ([]int, error) {
	ps := exec.Command("ps", "-A", "-o", "pid=,ppid=")
	out, err := ps.Output()
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	parents := map[int]int{}
	scan := bufio.NewScanner(bytes.NewReader(out))
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) != 2 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 == nil && err2 == nil && pid != ps.Process.Pid {
			parents[pid] = ppid
		}
	}
	return descendants(root, parents), nil
}

func listening(pids []int) ([]int, error) {
	list := make([]string, 0, len(pids))
	for _, pid := range pids {
		list = append(list, strconv.Itoa(pid))
	}
	out, err := exec.Command("lsof", "-nP", "-a", "-p", strings.Join(list, ","), "-iTCP", "-sTCP:LISTEN", "-F", "n").Output()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return nil, fmt.Errorf("list listening ports: %w", err)
	}

	var ports []int
	scan := bufio.NewScanner(bytes.NewReader(out))
	for scan.Scan() {
		name, ok := strings.CutPrefix(scan.Text(), "n")
		if !ok {
			continue
		}
		host, portText, err := net.SplitHostPort(name)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if host == "*" || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified())) {
			ports = append(ports, port)
		}
	}
	return ports, scan.Err()
}
