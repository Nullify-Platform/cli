package mcp

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/scanfile"
)

// maxResultBytes bounds the text of one tool result or resource. It is more
// than AI tools accept, so it only stops a result that no client could use.
const maxResultBytes = 256 << 10

// signedURL matches a presigned download URL. Its query holds an access key ID
// that the download needs.
var signedURL = regexp.MustCompile(`https://[^\s"'<>]*(?i:x-amz-signature|x-goog-signature)=[^\s"'<>]*`)

// toolResult returns data as a tool result. Repository and customer text can hold
// a secret, so every result has its secrets withheld and a bounded length.
func toolResult(data string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{mcp.NewTextContent(safeResultText(data))},
	}
}

func toolError(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{mcp.NewTextContent(safeResultText(fmt.Sprintf("Error: %v", err)))},
		IsError: true,
	}
}

// wrapDownload is wrapTyped for a route that answers with a presigned URL. It
// keeps that URL whole and withholds the secrets in the rest of the answer.
func wrapDownload[T any](out *T, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return toolError(err), nil
	}
	b, err := json.Marshal(out)
	if err != nil {
		return toolError(err), nil
	}

	data := string(b)
	var text strings.Builder
	last := 0
	for _, loc := range signedURL.FindAllStringIndex(data, -1) {
		before, _ := scanfile.Redact(data[last:loc[0]])
		text.WriteString(before)
		text.WriteString(data[loc[0]:loc[1]])
		last = loc[1]
	}
	rest, _ := scanfile.Redact(data[last:])
	text.WriteString(rest)
	return &mcp.CallToolResult{Content: []mcp.Content{mcp.NewTextContent(cutResult(text.String()))}}, nil
}

func safeResultText(text string) string {
	safe, _ := scanfile.Redact(text)
	return cutResult(safe)
}

func cutResult(text string) string {
	if len(text) <= maxResultBytes {
		return text
	}
	end := maxResultBytes
	for !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + fmt.Sprintf("\n[Cut: this is the first %d of %d bytes. Ask for less, for example with a filter or a smaller limit.]", end, len(text))
}

// oneLine returns text from the API as one safe line of at most width characters,
// with its secrets withheld. The secrets go first, so a cut cannot hide one.
func oneLine(text string, width int) string {
	safe, _ := scanfile.Redact(text)
	return output.Cell(safe, width)
}

// paragraph returns text from the API with its line breaks, at most limit
// characters long and with its secrets withheld, and whether it was cut.
func paragraph(text string, limit int) (string, bool) {
	safe, _ := scanfile.Redact(text)
	runes := []rune(output.RedactSignedURLs(strings.TrimSpace(chat.SafeText(safe))))
	if len(runes) <= limit {
		return string(runes), false
	}
	return string(runes[:limit]), true
}
