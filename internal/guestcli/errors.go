package guestcli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Exit codes of the guest commands. They are stable: an agent decides on
// them what to do next.
const (
	ExitFailed           = 1
	ExitNoSession        = 2
	ExitTemporary        = 3
	ExitInput            = 4
	ExitNotAllowed       = 5
	ExitApprovalRequired = 6
	ExitNotConnected     = 7
	ExitUnknownResult    = 8
)

type exitError struct {
	code int
	text string
}

func (e *exitError) Error() string { return e.text }

// ExitCode returns the exit code of the process for this error.
func (e *exitError) ExitCode() int { return e.code }

// The reasons why a guest command fails. Each one has its own exit code.
var (
	ErrFailed           error = &exitError{ExitFailed, "failed"}
	ErrNoSession        error = &exitError{ExitNoSession, "no usable session"}
	ErrTemporary        error = &exitError{ExitTemporary, "temporary failure, try again later"}
	ErrInput            error = &exitError{ExitInput, "wrong input"}
	ErrNotAllowed       error = &exitError{ExitNotAllowed, "not allowed, do not retry"}
	ErrApprovalRequired error = &exitError{ExitApprovalRequired, "approval required"}
	ErrNotConnected     error = &exitError{ExitNotConnected, "integration not connected"}
	ErrUnknownResult    error = &exitError{ExitUnknownResult, "the change may or may not have been made, check before you send it again"}
)

const (
	codeApprovalRequired = "approval_required"
	codeApprovalUnusable = "approval_unusable"
	codeDisconnected     = "integration_disconnected"
	codeSessionInactive  = "session_inactive"

	maxSentence = 1000
)

// refusal is the error body of the gateway. The tool routes put the sentence
// in error and the code in context. The git and provider routes put the code
// in error and the sentence in message.
type refusal struct {
	code     string
	sentence string
}

func readRefusal(resp response) refusal {
	var body struct {
		Error   any    `json:"error"`
		Message string `json:"message"`
		Context struct {
			Code string `json:"code"`
		} `json:"context"`
	}
	text := strings.TrimSpace(string(resp.body))
	if err := json.Unmarshal(resp.body, &body); err == nil {
		code, _ := body.Error.(string)
		if body.Message != "" {
			return refusal{code: code, sentence: body.Message}
		}
		if code != "" {
			return refusal{code: body.Context.Code, sentence: code}
		}
	}
	if text == "" {
		text = http.StatusText(resp.status)
	}
	if len(text) > maxSentence {
		text = strings.ToValidUTF8(text[:maxSentence], "") + "..."
	}
	return refusal{sentence: text}
}

// statusError returns the error of a response that is not a success. read
// says that the request changed nothing.
func statusError(resp response, read bool) error {
	r := readRefusal(resp)
	return fmt.Errorf("%w: %s (HTTP %d)", refusalKind(resp, r.code, read), r.sentence, resp.status)
}

func refusalKind(resp response, code string, read bool) error {
	switch {
	case code == codeApprovalRequired:
		return ErrApprovalRequired
	case code == codeDisconnected:
		return ErrNotConnected
	case code == codeApprovalUnusable:
		return ErrUnknownResult
	case resp.status == http.StatusUnauthorized, code == codeSessionInactive:
		return ErrNoSession
	case resp.status == http.StatusTooManyRequests, rateLimited(resp):
		return ErrTemporary
	case resp.status == http.StatusForbidden:
		return ErrNotAllowed
	case resp.status == http.StatusBadRequest, resp.status == http.StatusNotFound,
		resp.status == http.StatusMethodNotAllowed, resp.status == http.StatusUnprocessableEntity:
		return ErrInput
	case resp.status >= http.StatusInternalServerError && !read:
		return ErrUnknownResult
	case temporaryStatus(resp.status):
		return ErrTemporary
	}
	return ErrFailed
}

// rateLimited reports a provider that answers 403 because the caller sent
// too many requests.
func rateLimited(resp response) bool {
	return resp.status == http.StatusForbidden &&
		(resp.header.Get("Retry-After") != "" || resp.header.Get("X-RateLimit-Remaining") == "0")
}

func temporaryStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}
