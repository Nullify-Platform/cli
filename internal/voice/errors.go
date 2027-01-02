package voice

import "errors"

// ErrSessionExpired indicates the scheduled end of a gateway stream.
var ErrSessionExpired = errors.New("voice session expired")
