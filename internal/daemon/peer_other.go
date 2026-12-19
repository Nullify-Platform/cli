//go:build !linux && !darwin

package daemon

import (
	"fmt"
	"net"
)

func peerUID(net.Conn) (int, error) {
	return -1, fmt.Errorf("%w: peer credentials unsupported on this platform", ErrPeer)
}

const peerUIDSupported = false
