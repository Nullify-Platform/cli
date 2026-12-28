package apierror

import (
	"cmp"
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
	Error string `json:"error"`
	// Code is text on the routes that name a reason, and a number on the others.
	Code    any            `json:"code"`
	Message string         `json:"message"`
	RetryAt string         `json:"retryAt"`
	Context map[string]any `json:"context,omitempty"`
	Fields  []struct {
		Path    string `json:"path"`
		Message string `json:"message"`
	} `json:"fields"`
	// Answered is the answer that won, on a request that another client answered first.
	Answered struct {
		Via string `json:"via"`
		By  struct {
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"by"`
	} `json:"answered"`
}

// message returns the message, then each wrong field of the request and who answered it first.
func (b errorBody) message() string {
	text := b.Message
	for _, field := range b.Fields {
		text += fmt.Sprintf(" %s: %s", field.Path, field.Message)
	}
	if by := cmp.Or(b.Answered.By.Name, b.Answered.By.Email); by != "" {
		text += fmt.Sprintf(" Answered by %s.", by)
		if b.Answered.Via != "" {
			text += fmt.Sprintf(" Answered from: %s.", b.Answered.Via)
		}
	}
	return text
}

// APIError represents a structured error response from the Nullify API.
type APIError struct {
	StatusCode int
	Message    string
	Context    map[string]any
	// Code is the reason that the server names, such as session_ended. It is empty when the server names none.
	Code string
	// RetryAt is the RFC 3339 time after which the request can succeed, or empty.
	RetryAt string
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
		return fmt.Sprintf("the Developer firewall package operation is unavailable on this server (API error %d on %s)", e.StatusCode, e.Path)
	}
	if e.IsRouteMissing() && strings.HasPrefix(e.route, "/admin/git-firewall/") {
		return fmt.Sprintf("the Developer firewall Git operation is unavailable on this server (API error %d on %s)", e.StatusCode, e.Path)
	}
	if e.IsRouteMissing() && strings.HasPrefix(e.route, "/manager/agent-sessions") {
		return "this Nullify server does not support cloud agents yet; it needs an update"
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
		decoded := json.Unmarshal(body, &errBody) == nil
		if code, _ := errBody.Code.(string); decoded && code != "" && errBody.Message != "" {
			return &APIError{
				StatusCode: resp.StatusCode,
				Message:    boundMessage(errBody.message()),
				Code:       code,
				RetryAt:    errBody.RetryAt,
				Method:     method,
				Path:       path,
			}
		}
		if decoded && errBody.Error != "" {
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
