package daemon

import "errors"

var (
	// ErrBadCursor indicates a malformed cursor string.
	ErrBadCursor = errors.New("invalid cursor")

	// ErrLineTooLong indicates a wire frame exceeded MaxLine bytes.
	ErrLineTooLong = errors.New("wire line exceeds maximum size")

	// ErrNoHandshake indicates the peer closed or emitted too much non-protocol output before hello.
	ErrNoHandshake = errors.New("no daemon handshake received")

	// ErrVersionMismatch indicates the peer uses an unsupported protocol version.
	ErrVersionMismatch = errors.New("unsupported daemon protocol version")

	// ErrSessionNotFound indicates the requested session does not exist.
	ErrSessionNotFound = errors.New("session not found")

	// ErrSessionExists indicates a session with the requested identifier already exists.
	ErrSessionExists = errors.New("session already exists")

	// ErrInvalidSessionID indicates a session identifier contains disallowed characters.
	ErrInvalidSessionID = errors.New("invalid session id")

	// ErrDaemonNotRunning indicates no daemon is listening on the configured socket.
	ErrDaemonNotRunning = errors.New("daemon is not running")

	// ErrInvalidAction indicates a requested control action is not valid for the session state.
	ErrInvalidAction = errors.New("invalid session action")

	// ErrUnsupportedPlatform indicates the current operating system does not support the requested service operation.
	ErrUnsupportedPlatform = errors.New("unsupported platform")

	// ErrHeartbeatTimeout indicates the peer stopped responding to keepalive pings.
	ErrHeartbeatTimeout = errors.New("daemon heartbeat timed out")

	// ErrServerClosed indicates the daemon server is shutting down or already stopped.
	ErrServerClosed = errors.New("daemon server is closed")

	// ErrInvalidServicePath indicates a service binary or directory path contains disallowed characters.
	ErrInvalidServicePath = errors.New("service path contains disallowed control characters")

	// ErrPeer indicates peer UID verification failed on a Unix socket connection.
	ErrPeer = errors.New("peer credential check failed")

	// ErrTooManySessions indicates the daemon reached its concurrent session limit.
	ErrTooManySessions = errors.New("maximum concurrent sessions reached")

	// ErrResourceSaturated indicates the host lacks sufficient disk, memory, or
	// session headroom to spawn another agent or headless browser.
	ErrResourceSaturated = errors.New("host resources saturated")
)

// ModelRefused says why the agent of a session does not change its model for a
// message.
type ModelRefused string

func (e ModelRefused) Error() string { return string(e) }
