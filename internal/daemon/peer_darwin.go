package daemon

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

func peerUID(conn net.Conn) (int, error) {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, fmt.Errorf("%w: not a unix socket", ErrPeer)
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return -1, fmt.Errorf("read peer socket: %w", err)
	}
	uid := -1
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		peerErr = e
		if e == nil {
			uid = int(cred.Uid)
		}
	}); err != nil {
		return -1, fmt.Errorf("read socket credentials: %w", err)
	}
	if peerErr != nil {
		return -1, fmt.Errorf("read socket credentials: %w", peerErr)
	}
	return uid, nil
}

const peerUIDSupported = true
