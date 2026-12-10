package output

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/chat"
)

// Cell returns v as one line that is safe to write to a terminal: escape sequences and control, bidirectional and
// invisible characters are removed, tabs and newlines become spaces, the query of a signed URL is removed, and the
// text is cut to width characters. A width of zero or less means DefaultWidth.
func Cell(v any, width int) string {
	if width <= 0 {
		width = DefaultWidth
	}
	return cut(RedactSignedURLs(chat.SafeLine(formatValue(v))), width)
}

// webURL matches an http or https URL up to the next space or quote.
var webURL = regexp.MustCompile(`https?://[^\s"'<>]+`)

// signedQueryKeys are the query parameters that carry the credentials of a signed (presigned) URL.
var signedQueryKeys = []string{
	"x-amz-signature", "x-amz-credential", "x-amz-security-token",
	"x-goog-signature", "x-goog-credential", "sig", "signature",
}

// RedactSignedURLs replaces the query of every signed URL in s with "[signed query removed]". A signed URL holds
// short-lived credentials that give access to the object to anyone who has the URL.
func RedactSignedURLs(s string) string {
	return webURL.ReplaceAllStringFunc(s, func(raw string) string {
		base, query, ok := strings.Cut(raw, "?")
		if !ok || !isSignedQuery(query) {
			return raw
		}
		return base + "?[signed query removed]"
	})
}

func isSignedQuery(query string) bool {
	for part := range strings.SplitSeq(strings.ToLower(query), "&") {
		key, _, _ := strings.Cut(part, "=")
		if slices.Contains(signedQueryKeys, key) {
			return true
		}
	}
	return false
}

// cut returns s with at most width characters, ending in an ellipsis when it was cut.
func cut(s string, width int) string {
	if utf8.RuneCountInString(s) <= width {
		return s
	}
	runes := []rune(s)
	return string(runes[:width-1]) + "…"
}
