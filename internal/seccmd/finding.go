package seccmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

// finding holds the fields of a finding that the commands show. It decodes a row of POST /admin/findings and the
// response of a GET of one finding.
type finding struct {
	ID                string          `json:"id"`
	Type              string          `json:"type"`
	Repository        string          `json:"repository"`
	FilePath          string          `json:"filePath"`
	PackageFilePath   string          `json:"packageFilePath"`
	StartLine         int             `json:"startLine"`
	PriorityOverride  string          `json:"priorityOverride"`
	EffectivePriority string          `json:"effectivePriority"`
	PriorityLabel     string          `json:"priorityLabel"`
	SeverityOverride  string          `json:"severityOverride"`
	Severity          string          `json:"severity"`
	AITitle           string          `json:"aiTitle"`
	Title             string          `json:"title"`
	Package           string          `json:"package"`
	EndpointPath      string          `json:"endpointPath"`
	TargetURL         string          `json:"targetUrl"`
	Host              string          `json:"host"`
	AutoFixState      string          `json:"autoFixState"`
	IsInternetReach   *bool           `json:"isInternetReachable"`
	Ticket            json.RawMessage `json:"ticket"`
}

func (f finding) title() string {
	if f.AITitle != "" {
		return f.AITitle
	}
	return f.Title
}

func (f finding) priority() string {
	for _, p := range []string{f.PriorityOverride, f.EffectivePriority, f.PriorityLabel} {
		if p != "" {
			return p
		}
	}
	return "UNPRIORITISED"
}

func (f finding) severity() string {
	if f.SeverityOverride != "" {
		return f.SeverityOverride
	}
	return f.Severity
}

// location returns file:line, or the package file, endpoint, URL or host of findings without a file.
func (f finding) location() string {
	switch {
	case f.FilePath != "" && f.StartLine > 0:
		return fmt.Sprintf("%s:%d", f.FilePath, f.StartLine)
	case f.FilePath != "":
		return f.FilePath
	case f.PackageFilePath != "":
		return f.PackageFilePath
	case f.EndpointPath != "":
		return f.EndpointPath
	case f.TargetURL != "":
		return f.TargetURL
	}
	return f.Host
}

// hasTicket reports whether the finding is linked to a ticket.
func (f finding) hasTicket() bool {
	var t struct {
		ProviderID string `json:"providerId"`
	}
	return json.Unmarshal(f.Ticket, &t) == nil && t.ProviderID != ""
}

// line returns the finding as one line: ID, priority, severity, title and location.
func (f finding) line() string {
	return fmt.Sprintf("%s  %-13s %-9s %s  %s", output.Cell(f.ID, 26), output.Cell(f.priority(), 13), output.Cell(f.severity(), 9),
		output.Cell(f.title(), 80), output.Cell(f.location(), 60))
}

// name returns the title and ID of the finding for a message, such as `"SQL injection in search" (01M...)`.
func (f finding) name() string {
	return fmt.Sprintf("%q (%s)", output.Cell(f.title(), 100), output.Cell(f.ID, 26))
}

// located is a finding with the operations of its type.
type located struct {
	finding
	kind findings.Type
}

// locate finds a finding by ID in any finding type. It searches the triaged findings first, because one request
// there covers every type. A finding that is not triaged is not in the search, so it then reads the finding from the
// route of each type in turn.
func locate(ctx context.Context, c *api.Client, id string) (located, error) {
	if id == "" {
		return located{}, findings.ErrFindingIDRequired
	}

	page, pageSize := 1, 1
	body, err := c.CreateAdminFindingsRaw(ctx, models.ModelsUnifiedFindingsQuery{FindingID: []string{id}, Page: &page, PageSize: &pageSize})
	if err != nil {
		return located{}, err
	}
	var out struct {
		Findings []finding `json:"findings"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return located{}, fmt.Errorf("%w: search findings: %w", ErrUnreadableResponse, err)
	}
	if len(out.Findings) == 1 && out.Findings[0].ID == id {
		kind, err := findings.Lookup(out.Findings[0].Type)
		if err != nil {
			return located{}, err
		}
		return located{finding: out.Findings[0], kind: kind}, nil
	}

	return locateByType(ctx, c, id)
}

// locateByType reads the finding from the route of every type in parallel and returns the first type, in name
// order, that has it. A type that answers 404 does not have it. When no type has it, the other failures are returned,
// because they can hide the finding.
func locateByType(ctx context.Context, c *api.Client, id string) (located, error) {
	names := findings.Names()
	found := make([][]byte, len(names))
	failed := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Go(func() {
			data, err := findings.Types[name].Get(ctx, c, id, nil)
			var apiErr *apierror.APIError
			switch {
			case errors.As(err, &apiErr) && apiErr.IsNotFound():
			case err != nil:
				failed[i] = fmt.Errorf("read %s finding %s: %w", name, output.Cell(id, 40), err)
			default:
				found[i] = data
			}
		})
	}
	wg.Wait()

	for i, name := range names {
		if found[i] == nil {
			continue
		}
		f, err := decodeFinding(found[i])
		if err != nil {
			return located{}, fmt.Errorf("read %s finding %s: %w", name, output.Cell(id, 40), err)
		}
		f.ID = id
		if f.Type == "" {
			f.Type = name
		}
		return located{finding: f, kind: findings.Types[name]}, nil
	}
	if err := errors.Join(failed...); err != nil {
		return located{}, err
	}
	return located{}, fmt.Errorf("%w: no finding of this organisation has the ID %s", ErrFindingNotFound, output.Cell(id, 40))
}

// decodeFinding reads a GET of one finding. Most types wrap the finding in a "finding" field.
func decodeFinding(data []byte) (finding, error) {
	var wrapped struct {
		Finding *finding `json:"finding"`
	}
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return finding{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}
	if wrapped.Finding != nil {
		return *wrapped.Finding, nil
	}

	var f finding
	if err := json.Unmarshal(data, &f); err != nil {
		return finding{}, fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}
	return f, nil
}

// findingID returns the first word of line as a finding ID, or a usage error.
func findingID(line, usage string) (string, string, error) {
	id, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	if id == "" || strings.HasPrefix(id, "-") {
		return "", "", fmt.Errorf("%w: %s", ErrUsage, usage)
	}
	return id, strings.TrimSpace(rest), nil
}
