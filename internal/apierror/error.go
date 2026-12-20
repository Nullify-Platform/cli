package apierror

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"
)

// MaxMessageBytes is the most bytes of an error body that an APIError keeps. A longer body is cut, and the message
// says how long the full body was.
const MaxMessageBytes = 2048

type errorBody struct {
	Error   string         `json:"error"`
	Context map[string]any `json:"context,omitempty"`
}

// APIError represents a structured error response from the Nullify API.
type APIError struct {
	StatusCode int
	Message    string
	Context    map[string]any
	// Method is the HTTP method of the request. It is empty when the response has no request.
	Method string
	Path   string
	route  string
}

// ContextReason returns the string value of context.reason when present in the structured API error body.
func (e *APIError) ContextReason() string {
	if e == nil || e.Context == nil {
		return ""
	}
	reason, _ := e.Context["reason"].(string)
	return reason
}

// Error returns the status, the route and the message of the API. For a permission denial it first says which
// permission the caller needs.
func (e *APIError) Error() string {
	if e.IsRouteMissing() && strings.HasPrefix(e.route, "/pkgfirewall/") {
		return fmt.Sprintf("package firewall operation is unavailable on this server (API error %d on %s)", e.StatusCode, e.Path)
	}
	if e.IsRouteMissing() && strings.HasPrefix(e.route, "/admin/git-firewall/") {
		return fmt.Sprintf("Git firewall operation is unavailable on this server (API error %d on %s)", e.StatusCode, e.Path)
	}
	if e.IsRouteMissing() {
		return fmt.Sprintf("operation is unavailable on this server, which may run an older Nullify version than this CLI (API error %d on %s)", e.StatusCode, e.Path)
	}

	if e.IsPermissionDenied() {
		return fmt.Sprintf("%s (API error %d on %s %s: %s)", e.permissionHint(), e.StatusCode, e.Method, e.Path, e.Message)
	}
	return fmt.Sprintf("API error %d on %s: %s", e.StatusCode, e.Path, e.Message)
}

// IsNotFound returns true if the error is a 404 Not Found.
func (e *APIError) IsNotFound() bool {
	return e.StatusCode == http.StatusNotFound
}

// IsUnauthorized returns true if the error is a 401 Unauthorized.
func (e *APIError) IsUnauthorized() bool {
	return e.StatusCode == http.StatusUnauthorized
}

// HandleErrorForRoute reads an HTTP error response for a route relative to the API base URL.
func HandleErrorForRoute(resp *http.Response, route string) error {
	err := handleError(resp)
	err.route = route
	return err
}

// HandleError reads an HTTP error response and returns a structured *APIError.
func HandleError(resp *http.Response) error {
	return handleError(resp)
}

func handleError(resp *http.Response) *APIError {
	method, path := "", ""
	if resp.Request != nil {
		method, path = resp.Request.Method, resp.Request.URL.Path
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("failed to read error body: %v", err),
			Method:     method,
			Path:       path,
		}
	}

	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		var errBody errorBody
		if json.Unmarshal(body, &errBody) == nil && errBody.Error != "" {
			return &APIError{
				StatusCode: resp.StatusCode,
				Message:    boundMessage(errBody.Error),
				Context:    errBody.Context,
				Method:     method,
				Path:       path,
			}
		}
	}

	return &APIError{
		StatusCode: resp.StatusCode,
		Message:    boundMessage(string(body)),
		Method:     method,
		Path:       path,
	}
}

// boundMessage returns msg cut to MaxMessageBytes on a character boundary, with a note of the full length when it
// was cut.
func boundMessage(msg string) string {
	if len(msg) <= MaxMessageBytes {
		return msg
	}
	n := MaxMessageBytes
	for n > 0 && !utf8.RuneStart(msg[n]) {
		n--
	}
	return fmt.Sprintf("%s... [cut at %d of %d bytes]", msg[:n], n, len(msg))
}
