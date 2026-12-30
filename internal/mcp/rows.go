package mcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/findings"
)

// maxPageSize is the most findings that one page of a findings tool returns.
const maxPageSize = 50

// defaultPageSize is the page size of a findings tool when the call sets no limit.
const defaultPageSize = 20

// errInvalidCursor reports a cursor that no findings tool returned.
var errInvalidCursor = errors.New("invalid cursor: pass the next_cursor value of an earlier result as it is")

// findingRow is the compact form of a finding that the findings tools return.
// nullify_get_finding returns the full record.
type findingRow struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Priority   string `json:"priority,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Title      string `json:"title"`
	Location   string `json:"location,omitempty"`
	Repository string `json:"repository,omitempty"`
}

// rawFinding holds the fields of a finding that a findingRow reads.
type rawFinding struct {
	ID                string `json:"id"`
	Type              string `json:"type"`
	Title             string `json:"title"`
	AITitle           string `json:"aiTitle"`
	Severity          string `json:"severity"`
	EffectivePriority string `json:"effectivePriority"`
	PriorityLabel     string `json:"priorityLabel"`
	Repository        string `json:"repository"`
	FilePath          string `json:"filePath"`
	PackageFilePath   string `json:"packageFilePath"`
	StartLine         int    `json:"startLine"`
	Package           string `json:"package"`
	Version           string `json:"version"`
	Host              string `json:"host"`
	Path              string `json:"path"`
	EndpointMethod    string `json:"endpointMethod"`
	EndpointPath      string `json:"endpointPath"`
	ResourceID        string `json:"resourceId"`
}

// findingPage is one page of compact findings. NextCursor is empty on the last page.
type findingPage struct {
	Findings   []findingRow `json:"findings"`
	Total      int          `json:"total"`
	Returned   int          `json:"returned"`
	Truncated  bool         `json:"truncated"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// toRow returns the compact form of one finding as the server sent it.
func toRow(raw json.RawMessage) (findingRow, error) {
	var f rawFinding
	if err := json.Unmarshal(raw, &f); err != nil {
		return findingRow{}, fmt.Errorf("%w: %w", findings.ErrUnreadableResponse, err)
	}

	title := f.AITitle
	if title == "" {
		title = f.Title
	}
	priority := f.EffectivePriority
	if priority == "" {
		priority = f.PriorityLabel
	}
	return findingRow{
		ID:         f.ID,
		Type:       f.Type,
		Priority:   priority,
		Severity:   f.Severity,
		Title:      title,
		Location:   f.location(),
		Repository: f.Repository,
	}, nil
}

// location says where the finding is: a file and line, a package, an endpoint
// or a cloud resource.
func (f rawFinding) location() string {
	var parts []string
	switch {
	case f.FilePath != "" && f.StartLine > 0:
		parts = append(parts, f.FilePath+":"+strconv.Itoa(f.StartLine))
	case f.FilePath != "":
		parts = append(parts, f.FilePath)
	}

	switch {
	case f.Package != "" && f.Version != "":
		parts = append(parts, f.Package+"@"+f.Version)
	case f.Package != "":
		parts = append(parts, f.Package)
	}

	endpoint := strings.TrimSpace(f.EndpointMethod + " " + f.Host + f.EndpointPath)
	if f.EndpointPath == "" {
		endpoint = strings.TrimSpace(f.EndpointMethod + " " + f.Host + f.Path)
	}
	if endpoint != "" {
		parts = append(parts, endpoint)
	}

	if f.ResourceID != "" {
		parts = append(parts, f.ResourceID)
	}
	return strings.Join(parts, " ")
}

// toPage returns the compact rows of a search result, with the cursor of the
// page after page when the server holds more.
func toPage(result findings.SearchResult, scope string, page, size int) (findingPage, error) {
	out := findingPage{Findings: make([]findingRow, 0, len(result.Findings)), Total: result.Total, Returned: result.Returned, Truncated: result.Truncated}
	for _, raw := range result.Findings {
		row, err := toRow(raw)
		if err != nil {
			return findingPage{}, err
		}
		out.Findings = append(out.Findings, row)
	}
	if result.Truncated && result.Returned > 0 {
		out.NextCursor = encodeCursor(cursor{Scope: scope, Page: page + 1, Size: size})
	}
	return out, nil
}

// cursor is the position of the next page of a findings tool. Scope is the
// finding type for get_findings_for_repo and empty for nullify_search_findings.
type cursor struct {
	Scope string
	Page  int
	Size  int
}

// cursorVersion starts the text of every cursor, so that a later format can be
// told apart.
const cursorVersion = "v1"

func encodeCursor(c cursor) string {
	text := strings.Join([]string{cursorVersion, c.Scope, strconv.Itoa(c.Page), strconv.Itoa(c.Size)}, "|")
	return base64.RawURLEncoding.EncodeToString([]byte(text))
}

// decodeCursor reads a cursor. An empty text is the first page of size.
func decodeCursor(text string, size int) (cursor, error) {
	if text == "" {
		return cursor{Page: 1, Size: size}, nil
	}

	b, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return cursor{}, errInvalidCursor
	}
	fields := strings.Split(string(b), "|")
	if len(fields) != 4 || fields[0] != cursorVersion {
		return cursor{}, errInvalidCursor
	}

	page, pageErr := strconv.Atoi(fields[2])
	size, sizeErr := strconv.Atoi(fields[3])
	if pageErr != nil || sizeErr != nil || page < 1 || size < 1 || size > maxPageSize {
		return cursor{}, errInvalidCursor
	}
	return cursor{Scope: fields[1], Page: page, Size: size}, nil
}

// pageSize returns the page size of the limit argument: defaultPageSize when
// it is not set, and at most maxPageSize.
func pageSize(args map[string]any) int {
	return min(max(getIntArg(args, "limit", defaultPageSize), 1), maxPageSize)
}
