// Package gateway provides a direct Nullify AI Gateway client, an in-process
// streaming agent session, and a loopback reverse proxy for external CLIs.
package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var (
	// ErrUnauthorized indicates that gateway authentication or token minting failed (HTTP 401).
	ErrUnauthorized = errors.New("gateway authentication failed")
	// ErrNoAuthToken indicates that the Nullify login token for a gateway token mint could not be read.
	ErrNoAuthToken = errors.New("resolve nullify auth token")
	// ErrForbidden indicates that the gateway denied access due to policy or user block (HTTP 403).
	ErrForbidden = errors.New("ai gateway access forbidden")
	// ErrUnavailable indicates that the installation does not serve the AI gateway (HTTP 501). A new try gets the same answer.
	ErrUnavailable = errors.New("ai gateway is not available")
	// ErrModelNotAllowed indicates that the requested model is not allowed by tenant or user policy (HTTP 403).
	ErrModelNotAllowed = errors.New("ai gateway model not allowed")
	// ErrNoModel indicates that nobody chose a model and the gateway named none to start with.
	ErrNoModel = errors.New("the ai gateway named no model, so choose one with /model or --model")
	// ErrBudgetExceeded indicates that the user or tenant AI budget limit was reached.
	ErrBudgetExceeded = errors.New("ai gateway budget exceeded")
	// ErrRateLimited indicates that the gateway rejected the request due to rate limits.
	ErrRateLimited = errors.New("ai gateway rate limited")
	// ErrInvalidProvider indicates an unsupported AI gateway provider name.
	ErrInvalidProvider = errors.New("unsupported ai gateway provider")
	// ErrSessionClosed indicates that the gateway session has been closed.
	ErrSessionClosed = errors.New("gateway session is closed")
	// ErrTurnInProgress indicates that another turn is currently running.
	ErrTurnInProgress = errors.New("a gateway turn is already running")
	// ErrApprovalPartial is returned for an approval of a request that is too long to show in full.
	ErrApprovalPartial = errors.New("the request is too long to show in full, so you can only deny it")
	// ErrNonLoopbackListen indicates a proxy listen address outside loopback.
	ErrNonLoopbackListen = errors.New("gateway proxy must listen on loopback only")
)

// BudgetError describes an HTTP 402 or 429 budget or rate-limit rejection from the AI Gateway.
type BudgetError struct {
	StatusCode              int
	Message                 string
	ResetAt                 time.Time
	RetryAfter              time.Duration
	DailyRemainingCredits   string
	MonthlyRemainingCredits string
	BudgetLimit             bool
}

// Error formats a user-facing budget or rate-limit message including any reset time.
func (e *BudgetError) Error() string {
	var parts []string
	switch {
	case e.StatusCode == http.StatusPaymentRequired || e.BudgetLimit:
		if e.Message != "" {
			parts = append(parts, fmt.Sprintf("AI budget limit reached (HTTP %d): %s", e.StatusCode, e.Message))
		} else {
			parts = append(parts, fmt.Sprintf("AI budget limit reached (HTTP %d)", e.StatusCode))
		}
	default:
		if e.Message != "" {
			parts = append(parts, fmt.Sprintf("AI gateway rate limited (HTTP %d): %s", e.StatusCode, e.Message))
		} else {
			parts = append(parts, fmt.Sprintf("AI gateway rate limited (HTTP %d)", e.StatusCode))
		}
	}

	if !e.ResetAt.IsZero() {
		parts = append(parts, "resets at "+e.ResetAt.UTC().Format(time.RFC3339))
	} else if e.RetryAfter > 0 {
		parts = append(parts, fmt.Sprintf("retry after %s", e.RetryAfter.Round(time.Second)))
	}

	if e.DailyRemainingCredits != "" || e.MonthlyRemainingCredits != "" {
		var rem []string
		if e.DailyRemainingCredits != "" {
			rem = append(rem, "daily credits remaining: "+e.DailyRemainingCredits)
		}
		if e.MonthlyRemainingCredits != "" {
			rem = append(rem, "monthly credits remaining: "+e.MonthlyRemainingCredits)
		}
		parts = append(parts, "("+strings.Join(rem, ", ")+")")
	}

	return strings.Join(parts, "; ")
}

// Unwrap lets callers match BudgetError with errors.Is against ErrBudgetExceeded or ErrRateLimited.
func (e *BudgetError) Unwrap() error {
	if e.StatusCode == http.StatusPaymentRequired || e.BudgetLimit {
		return ErrBudgetExceeded
	}
	return ErrRateLimited
}
