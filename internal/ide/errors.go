package ide

import "errors"

// Errors for a lock file directory that the CLI must not use.
var (
	ErrDirOwner = errors.New("lock file directory is not owned by the current user")
	ErrDirMode  = errors.New("lock file directory is writable by the group or by other users")
)

// Errors for a lock file that the CLI does not use.
var (
	ErrLockSymlink       = errors.New("lock file is a symbolic link or was replaced")
	ErrLockNotRegular    = errors.New("lock file is not a regular file")
	ErrLockOwner         = errors.New("lock file is not owned by the current user")
	ErrLockMode          = errors.New("lock file has group or other permission bits")
	ErrLockTooLarge      = errors.New("lock file is larger than 64 KiB")
	ErrLockFormat        = errors.New("lock file is not valid")
	ErrLockVersion       = errors.New("lock file needs a newer nullify cli")
	ErrLockTransport     = errors.New("lock file transport is not ws")
	ErrLockPort          = errors.New("lock file port does not match its file name")
	ErrLockToken         = errors.New("lock file auth token is not 64 hex characters")
	ErrProcessDead       = errors.New("editor process is not alive")
	ErrWorkspaceMismatch = errors.New("working folder is not in the editor workspace folders")
)

// Errors for a connection to the editor extension.
var (
	ErrAuthRefused      = errors.New("editor extension refused the connection")
	ErrSubprotocol      = errors.New("editor extension did not accept the nullify-ide.v1 subprotocol")
	ErrVersionMismatch  = errors.New("editor extension needs a newer nullify cli")
	ErrClosed           = errors.New("editor connection closed")
	ErrUnsupported      = errors.New("editor extension does not support this method")
	ErrInvalidResponse  = errors.New("editor extension sent an invalid response")
	ErrMessageTooLarge  = errors.New("message is larger than 4 MiB")
	ErrContentTooLarge  = errors.New("diff content is larger than 2 MiB")
	ErrRelativePath     = errors.New("path is not absolute")
	ErrOutsideWorkspace = errors.New("path is outside the editor workspace folders")
	ErrNotFound         = errors.New("editor has no such file or diff")
	ErrBusy             = errors.New("editor already shows a diff for this path")
	ErrDiffClosed       = errors.New("editor closed the diff without a choice")
)

var errClosedByClient = errors.New("connection closed by the cli")
