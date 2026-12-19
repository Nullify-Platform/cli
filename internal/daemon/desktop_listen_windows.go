//go:build windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"strings"
)

func listenDesktopIPC(_, addrPath string) (net.Listener, string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", nil, fmt.Errorf("listen desktop ipc loopback tcp: %w", err)
	}
	addr := ln.Addr().String()
	if err := os.WriteFile(addrPath, []byte(addr), 0o600); err != nil {
		_ = ln.Close()
		return nil, "", nil, fmt.Errorf("write desktop ipc addr: %w", err)
	}
	cleanup := func() {
		_ = os.Remove(addrPath)
	}
	return ln, addr, cleanup, nil
}

func dialDesktopIPC(_, addrPath string) (net.Conn, error) {
	raw, err := os.ReadFile(addrPath)
	if err != nil {
		return nil, err
	}
	return net.Dial("tcp", strings.TrimSpace(string(raw)))
}
