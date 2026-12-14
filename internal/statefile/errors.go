package statefile

import "errors"

// ErrTooLarge indicates that the file exceeds the size limit for its type.
var ErrTooLarge = errors.New("file is too large")
