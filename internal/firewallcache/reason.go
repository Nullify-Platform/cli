package firewallcache

import (
	"errors"
	"strings"
)

const (
	// MinOverrideReasonLen is the minimum required length for a break-glass override or exception justification.
	MinOverrideReasonLen = 8
	// MaxOverrideReasonLen is the maximum allowed length for a break-glass override or exception justification.
	MaxOverrideReasonLen = 512
)

// ErrInvalidOverrideReason is returned when an override or exception justification is missing, multiline, or out of bounds.
var ErrInvalidOverrideReason = errors.New("reason must be a single line between 8 and 512 characters")

// ValidateOverrideReason validates a break-glass override or exception request justification.
func ValidateOverrideReason(reason string) (string, error) {
	if strings.ContainsAny(reason, "\r\n\x00") {
		return "", ErrInvalidOverrideReason
	}
	trimmed := strings.TrimSpace(reason)
	if len(trimmed) < MinOverrideReasonLen || len(trimmed) > MaxOverrideReasonLen {
		return "", ErrInvalidOverrideReason
	}
	return trimmed, nil
}
