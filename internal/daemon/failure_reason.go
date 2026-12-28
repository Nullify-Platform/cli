package daemon

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const (
	failureTailMaxBytes   = 8 << 10
	maxFailureReasonRunes = 240
)

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newTailBuffer(maxBytes int) *tailBuffer {
	if maxBytes <= 0 {
		maxBytes = failureTailMaxBytes
	}
	return &tailBuffer{max: maxBytes}
}

func (t *tailBuffer) Write(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return
	}
	if overflow := len(t.buf) + len(p) - t.max; overflow > 0 {
		t.buf = append(t.buf[:0], t.buf[overflow:]...)
	}
	t.buf = append(t.buf, p...)
}

func (t *tailBuffer) String() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

var (
	urlUserinfoPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^\s/?#@]+@)`)
	bearerTokenPattern = regexp.MustCompile(`(?i)\b((?:Bearer|Basic|Token)\s+)[A-Za-z0-9._~+/=-]{8,}`)
	jwtTokenPattern    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	prefixedKeyPattern = regexp.MustCompile(`\b(?:sk|pk|rk|tok|pat|nlf)[_-][A-Za-z0-9_-]{10,}\b`)
	kvSecretPattern    = regexp.MustCompile(`(?i)\b((?:[A-Za-z0-9_-]*[_-])?(?:api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret(?:[_-]?key)?|password|passwd|token)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;)}\]]+)`)
)

// maskFailureTokens replaces known secrets and token-like substrings before
// surfacing process failure output to remote clients.
func maskFailureTokens(s string) string {
	masked := urlUserinfoPattern.ReplaceAllString(s, `${1}[REDACTED]@`)
	redacted, _ := scanfile.Redact(masked)
	redacted = bearerTokenPattern.ReplaceAllString(redacted, `${1}[REDACTED]`)
	redacted = jwtTokenPattern.ReplaceAllString(redacted, `[REDACTED]`)
	redacted = prefixedKeyPattern.ReplaceAllString(redacted, `[REDACTED]`)
	redacted = kvSecretPattern.ReplaceAllString(redacted, `${1}[REDACTED]`)
	return redacted
}

// formatProcessFailureReason produces a concise, ANSI-stripped, secret-masked,
// rune-bounded failure reason from a non-zero exit code and recent stderr/stdout.
func formatProcessFailureReason(exitCode int, stderrTail, stdoutTail string) string {
	base := fmt.Sprintf("exited with code %d", exitCode)
	summary := extractFailureSummary(stderrTail)
	if summary == "" {
		summary = extractFailureSummary(stdoutTail)
	}
	if summary == "" {
		return base
	}
	return boundRunes(base+": "+summary, maxFailureReasonRunes)
}

// sanitizeFailureReason cleans, redacts, and bounds a driver failure message.
func sanitizeFailureReason(raw string) string {
	summary := extractFailureSummary(raw)
	if summary == "" {
		return "failed"
	}
	return boundRunes(summary, maxFailureReasonRunes)
}

func extractFailureSummary(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	cleaned := chat.SafeText(normalized)

	var lines []string
	for _, line := range strings.Split(cleaned, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" || isNoiseSeparator(line) {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return ""
	}

	summary := lines[len(lines)-1]
	if len(lines) >= 2 && len([]rune(summary)) < 80 {
		combined := lines[len(lines)-2] + "; " + summary
		if len([]rune(combined)) <= maxFailureReasonRunes {
			summary = combined
		}
	}
	summary = maskFailureTokens(summary)
	return boundRunes(summary, maxFailureReasonRunes)
}

func isNoiseSeparator(line string) bool {
	for _, r := range line {
		switch r {
		case '-', '=', '_', '~', '*', '─', '━', '═', '│', '┃', '┌', '┐', '└', '┘', '╭', '╮', '╰', '╯', ' ':
		default:
			return false
		}
	}
	return true
}

func boundRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}
