package statefile

import "errors"

// ErrTooLarge indicates that the file exceeds the size limit for its type.
var ErrTooLarge = errors.New("file is too large")

// ErrNotRegular indicates a symbolic link, directory or other special file.
var ErrNotRegular = errors.New("not a regular file")
