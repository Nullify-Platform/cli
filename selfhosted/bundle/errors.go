package bundle

import "errors"

var (
	// ErrUnsafeEntry is returned for a bundle entry that could write outside the bundle directory, or that is
	// not a plain file or directory.
	ErrUnsafeEntry = errors.New("unsafe bundle entry")
	// ErrBadBundle is returned when a bundle does not have the layout of an offline bundle.
	ErrBadBundle = errors.New("not an offline bundle")
	// ErrChanged is returned when a bundle changed on disk between the check and the import.
	ErrChanged = errors.New("the bundle changed during the import")
)
