package permissions

import "errors"

var (
	// ErrInvalidRule is returned for a rule that cannot be parsed.
	ErrInvalidRule = errors.New("invalid permission rule")
	// ErrInvalidSettings is returned for a settings file that cannot be used. The error names the file.
	ErrInvalidSettings = errors.New("invalid settings file")
	// ErrManaged is returned for a change that the organisation's managed settings do not allow.
	ErrManaged = errors.New("your organisation manages this setting")
	// ErrDenied is returned by Approve for a request that the engine denies.
	ErrDenied = errors.New("the request is denied")
	// ErrUnknownSuggestion is returned by Approve for a suggestion that the engine did not offer for the request.
	ErrUnknownSuggestion = errors.New("the suggestion is not offered for this request")
	// ErrInvalidScope is returned by AddRule for an unknown scope or behavior.
	ErrInvalidScope = errors.New("invalid rule scope or behavior")
	// ErrTrustRefused is returned by Trust for a folder that cannot be trusted, such as the home folder.
	ErrTrustRefused = errors.New("this folder cannot be trusted")
	// ErrInvalidDir is returned by AddDir for a path that cannot be added as a working folder.
	ErrInvalidDir = errors.New("the folder cannot be added")
	// ErrUnresolvablePath is returned by ResolvePath for a broken or looping symbolic link.
	ErrUnresolvablePath = errors.New("the path cannot be resolved")
)
