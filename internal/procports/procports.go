// Package procports finds the TCP ports that a process and its descendants
// listen on, on the loopback interface of this machine.
package procports

import (
	"errors"
	"slices"
)

// ErrUnsupported means this platform cannot list the ports of a process.
var ErrUnsupported = errors.New("listing the ports of a process is not supported on this platform")

// Supported reports whether this platform can list the ports of a process.
func Supported() bool { return supported }

// Loopback returns the TCP ports in LISTEN state that root or one of its
// descendants holds and that a client on 127.0.0.1 or ::1 can reach: ports
// bound to a loopback address or to every address. A root of 0 or less has
// no ports.
func Loopback(root int) ([]int, error) {
	if root <= 0 {
		return nil, nil
	}
	pids, err := tree(root)
	if err != nil {
		return nil, err
	}
	ports, err := listening(pids)
	if err != nil {
		return nil, err
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

// Descendants returns every process under root, without root. A root of 0
// or less has none.
func Descendants(root int) ([]int, error) {
	if root <= 0 {
		return nil, nil
	}
	pids, err := tree(root)
	if err != nil {
		return nil, err
	}
	return pids[1:], nil
}

// descendants returns root and every process under it in parents, a map
// from each pid to its parent pid.
func descendants(root int, parents map[int]int) []int {
	children := map[int][]int{}
	for pid, ppid := range parents {
		children[ppid] = append(children[ppid], pid)
	}
	out := []int{root}
	for i := 0; i < len(out); i++ {
		out = append(out, children[out[i]]...)
	}
	return out
}
