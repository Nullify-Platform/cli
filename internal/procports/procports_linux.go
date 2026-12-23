//go:build linux

package procports

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const supported = true

const tcpListen = "0A"

func tree(root int) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	parents := map[int]int{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		stat := string(raw)
		end := strings.LastIndexByte(stat, ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(stat[end+1:])
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}
		parents[pid] = ppid
	}
	return descendants(root, parents), nil
}

func listening(pids []int) ([]int, error) {
	inodes := map[string]bool{}
	for _, pid := range pids {
		dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok {
				inodes[strings.TrimSuffix(inode, "]")] = true
			}
		}
	}

	var ports []int
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		found, err := listeningIn(table, inodes)
		if err != nil {
			return nil, err
		}
		ports = append(ports, found...)
	}
	return ports, nil
}

// listeningIn reads a /proc/net/tcp table and returns the loopback ports in
// LISTEN state whose socket inode is in inodes.
func listeningIn(path string, inodes map[string]bool) ([]int, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var ports []int
	scan := bufio.NewScanner(f)
	scan.Scan()
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) < 10 || fields[3] != tcpListen || !inodes[fields[9]] {
			continue
		}
		addr, portHex, ok := strings.Cut(fields[1], ":")
		if !ok || !reachableOnLoopback(addr) {
			continue
		}
		port, err := strconv.ParseInt(portHex, 16, 32)
		if err != nil {
			continue
		}
		ports = append(ports, int(port))
	}
	return ports, scan.Err()
}

// reachableOnLoopback reports whether a hex address of /proc/net/tcp is a
// loopback address or the any address. IPv4 is one little-endian word;
// IPv6 is four little-endian words.
func reachableOnLoopback(addr string) bool {
	raw, err := hex.DecodeString(addr)
	if err != nil {
		return false
	}
	switch len(raw) {
	case 4:
		return raw[3] == 127 || (raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0)
	case 16:
		allZero := true
		for _, b := range raw {
			if b != 0 {
				allZero = false
			}
		}
		loopback := strings.EqualFold(addr, "00000000000000000000000001000000")
		mappedV4Loopback := strings.EqualFold(addr[:24], "0000000000000000FFFF0000") && raw[15] == 127
		return allZero || loopback || mappedV4Loopback
	default:
		return false
	}
}
