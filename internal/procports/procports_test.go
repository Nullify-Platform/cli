package procports

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoopbackListsThePortsOfAProcessTreeOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	child := exec.Command("sleep", "30")
	require.NoError(t, child.Start())
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })

	tests := []struct {
		name     string
		root     int
		wantPort bool
	}{
		{name: "the process that listens", root: os.Getpid(), wantPort: true},
		{name: "a parent of the process that listens", root: os.Getppid(), wantPort: true},
		{name: "a child that listens on nothing", root: child.Process.Pid, wantPort: false},
		{name: "no process", root: 0, wantPort: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ports, err := Loopback(tc.root)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tc.wantPort, slices.Contains(ports, port), "port %s in %v", strconv.Itoa(port), ports)
		})
	}
}

func TestDescendantsOfAProcessWithNoChildren(t *testing.T) {
	tests := []struct {
		name string
		root int
	}{
		{name: "this test process", root: os.Getpid()},
		{name: "no process", root: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pids, err := Descendants(tt.root)

			require.ErrorIs(t, err, nil)
			require.Empty(t, pids)
		})
	}
}
