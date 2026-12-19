package sandboxcli

import (
	"errors"
	"fmt"
)

var (
	// ErrNotFound indicates the requested sandbox or approval does not exist.
	ErrNotFound = errors.New("sandbox not found")

	// ErrUnauthorized indicates the request lacked valid authentication or permission.
	ErrUnauthorized = errors.New("unauthorized sandbox request")

	// ErrInvalidRequest indicates a malformed or unsupported sandbox request.
	ErrInvalidRequest = errors.New("invalid sandbox request")
)

// APIError captures a non-2xx HTTP response from the sandbox API.
type APIError struct {
	StatusCode int
	Route      string
	Message    string
}

// Error formats the HTTP error concisely.
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("sandbox API %s returned %d: %s", e.Route, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("sandbox API %s returned %d", e.Route, e.StatusCode)
}

// Unwrap maps HTTP status codes to package sentinel errors.
func (e *APIError) Unwrap() error {
	switch e.StatusCode {
	case 400, 422:
		return ErrInvalidRequest
	case 401, 403:
		return ErrUnauthorized
	case 404:
		return ErrNotFound
	default:
		return nil
	}
}
