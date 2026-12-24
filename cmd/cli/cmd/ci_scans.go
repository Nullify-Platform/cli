package cmd

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

// Errors for a repository whose scans did not finish or cannot be checked.
var (
	errNoFinishedScan = errors.New("no finished scan by Nullify")
	errScanStateRead  = errors.New("cannot check that Nullify finished a scan of the repository")
)

// scanCoveragePageSize is the largest page that the scan coverage route gives.
const scanCoveragePageSize = 500

// scanStates names the scanners that did not finish a scan of the default
// branch of a repository, and those that the server has no row for. The
// server leaves out the row of a scanner without findings for the teams of a
// token that is limited to them, so a missing row does not mean no scan.
type scanStates struct {
	unfinished []string
	unknown    []string
}

// readScanStates asks the server which of scanners finished a scan of repo.
func readScanStates(ctx context.Context, c *api.Client, repo models.ModelsRepositoryPublic, scanners []string) (scanStates, error) {
	rows := make([]*models.EndpointsScanCoverageRepo, len(scanners))
	errs := make([]error, len(scanners))
	var wg sync.WaitGroup
	for i, scanner := range scanners {
		wg.Go(func() { rows[i], errs[i] = scanCoverageRow(ctx, c, repo, scanner) })
	}
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		var apiErr *apierror.APIError
		switch {
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden:
			return scanStates{}, authError("%w: the server refused the scan state. The token needs the finding:read permission: %w", errScanStateRead, err)
		case isAccessDenied(err):
			return scanStates{}, authError("%w: the server did not accept the token. Check that it is valid and not expired: %w", errScanStateRead, err)
		default:
			return scanStates{}, networkError("%w: %w", errScanStateRead, err)
		}
	}

	var states scanStates
	for i, row := range rows {
		switch {
		case row == nil:
			states.unknown = append(states.unknown, scanners[i])
		case row.LastScanAt == nil || *row.LastScanAt == "":
			states.unfinished = append(states.unfinished, scanners[i])
		}
	}
	return states, nil
}

// scanCoverageRow returns the row of repo in the coverage of one scanner, or
// nil when the server has none. The route filters by name only, so the pages
// are searched for the ID. They are sorted by name, because the default order
// changes with each commit.
func scanCoverageRow(ctx context.Context, c *api.Client, repo models.ModelsRepositoryPublic, scanner string) (*models.EndpointsScanCoverageRepo, error) {
	limit, sortBy, sortOrder := scanCoveragePageSize, "name", "asc"
	for offset := 0; ; {
		page, err := c.ListAdminAssessmentsScanCoverage(ctx, api.ListAdminAssessmentsScanCoverageInput{
			Type: &scanner, Search: &repo.Repository, SortBy: &sortBy, SortOrder: &sortOrder, Limit: &limit, Offset: &offset,
		})
		if err != nil {
			return nil, err
		}
		i := slices.IndexFunc(page.Repositories, func(row models.EndpointsScanCoverageRepo) bool {
			return row.RepositoryID != nil && strings.EqualFold(*row.RepositoryID, repo.RepositoryID)
		})
		if i >= 0 {
			return &page.Repositories[i], nil
		}
		offset += len(page.Repositories)
		if len(page.Repositories) == 0 || page.TotalCount == nil || offset >= *page.TotalCount {
			return nil, nil
		}
	}
}
