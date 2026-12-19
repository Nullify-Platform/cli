//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
)

func listenDesktopIPC(socketPath, _ string) (net.Listener, string, func(), error) {
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen desktop ipc unix socket: %w", err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, "", nil, fmt.Errorf("chmod desktop ipc unix socket: %w", err)
	}
	cleanup := func() {
		_ = os.Remove(socketPath)
	}
	return ln, socketPath, cleanup, nil
}

func dialDesktopIPC(socketPath, _ string) (net.Conn, error) {
	return net.Dial("unix", socketPath)
}
