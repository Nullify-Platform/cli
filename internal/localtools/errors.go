package localtools

import "errors"

var (
	// ErrUnknownTool is returned for a call to a tool that this client did not declare.
	ErrUnknownTool = errors.New("unknown tool")
	// ErrInvalidInput is returned for input that does not match the tool's schema or limits.
	ErrInvalidInput = errors.New("invalid input")
	// ErrNotRead is returned for an edit of an existing file that was not read in this turn.
	ErrNotRead = errors.New("read the file with local_read first; an edit of an existing file needs a read since the user's last message")
	// ErrNotReadInFull is returned for a write that replaces or appends to an existing file when the reads in this
	// turn did not show every line in full.
	ErrNotReadInFull = errors.New("read all of the file with local_read first; replacing or appending to an existing file needs reads since the user's last message that show every line in full")
	// ErrFileChanged is returned when a file changed after it was read.
	ErrFileChanged = errors.New("the file changed after it was read; read it again")
	// ErrNoMatch is returned when old_string is not in the file.
	ErrNoMatch = errors.New("old_string was not found in the file")
	// ErrNotUnique is returned when old_string is in the file more than once and replace_all is false.
	ErrNotUnique = errors.New("old_string is in the file more than once")
	// ErrNoChange is returned when an edit or write would not change the file.
	ErrNoChange = errors.New("the change leaves the file the same")
	// ErrBinary is returned for a binary file.
	ErrBinary = errors.New("binary file")
	// ErrNotUTF8 is returned for a change to a file that is not UTF-8 text.
	ErrNotUTF8 = errors.New("the file is not UTF-8 text, so it cannot be changed")
	// ErrTooLarge is returned for a file that is over a size limit.
	ErrTooLarge = errors.New("the file is too large")
	// ErrIsDirectory is returned when a file tool gets a folder.
	ErrIsDirectory = errors.New("the path is a folder")
	// ErrNotDirectory is returned when a search gets a path that is not a folder or file.
	ErrNotDirectory = errors.New("the path is not a folder")
	// ErrNotRegular is returned for a device, pipe or socket.
	ErrNotRegular = errors.New("the path is not a regular file")
	// ErrNotFound is returned for a path that does not exist.
	ErrNotFound = errors.New("the path does not exist")
	// ErrSymlinkTarget is returned for a change to a symbolic link.
	ErrSymlinkTarget = errors.New("the path is a symbolic link")
	// ErrPathChanged is returned when a folder in a path became a symbolic link, or the file was replaced, after the
	// permission decision.
	ErrPathChanged = errors.New("the path changed after the permission decision; call the tool again")
	// ErrReadOnlyFile is returned for a change to a file with no write permission.
	ErrReadOnlyFile = errors.New("the file is read-only")
	// ErrCommandTooLong is returned for a shell command with more lines or bytes than the approval panel shows.
	ErrCommandTooLong = errors.New("the command is too long to show to the user")
	// ErrShellUnsupported is returned for a command on a system where the shell tool is not available.
	ErrShellUnsupported = errors.New("shell commands are not available on this system")
)
