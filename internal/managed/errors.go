package managed

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalid is returned for a managed settings file that does not parse or has a value of the wrong type.
	ErrInvalid = errors.New("the managed settings are not valid")
	// ErrUnsafe is returned for a managed settings file that a standard user can change: it is not owned by root
	// (Administrators or SYSTEM on Windows), or a group, other users or a standard user can write it.
	ErrUnsafe = errors.New("a standard user can change the managed settings")
	// ErrLocked is returned when a user tries to change a value that the managed settings set.
	ErrLocked = errors.New("the organisation manages this value")
)

// FileError is a problem with one managed settings file. It wraps ErrInvalid or ErrUnsafe.
type FileError struct {
	Path string
	Err  error
}

// Error returns the message that the CLI shows before it stops.
func (e *FileError) Error() string {
	return fmt.Sprintf("Your organisation's managed settings at %s are not valid: %s. Ask your IT team.", e.Path, e.Err)
}

func (e *FileError) Unwrap() error { return e.Err }

// LockedError is returned when a user tries to change Key, which the managed settings in Path set.
type LockedError struct {
	Key  string
	Path string
}

// Error returns the message that the CLI shows to the user.
func (e *LockedError) Error() string {
	return fmt.Sprintf("Your organisation manages %s on this device (%s). You cannot change it here.", e.Key, e.Path)
}

func (e *LockedError) Unwrap() error { return ErrLocked }
