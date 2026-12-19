package remotehosts

import "errors"

var (
	// ErrHostNotFound indicates the named host alias is not registered.
	ErrHostNotFound = errors.New("remote host not found")

	// ErrInvalidHostName indicates a host alias contains disallowed characters.
	ErrInvalidHostName = errors.New("invalid remote host name")

	// ErrInvalidSSH indicates an SSH destination is empty or malformed.
	ErrInvalidSSH = errors.New("invalid ssh destination")

	// ErrInvalidTransport indicates a transport other than daemon or tmux was requested.
	ErrInvalidTransport = errors.New("invalid transport: choose daemon or tmux")

	// ErrInvalidAgent indicates an unsupported default agent was requested.
	ErrInvalidAgent = errors.New("invalid agent: choose claude-code, codex, cursor-agent, antigravity, or gateway")

	// ErrInvalidRemoteBin indicates a remote binary path contains disallowed characters.
	ErrInvalidRemoteBin = errors.New("invalid remote binary path")
)
