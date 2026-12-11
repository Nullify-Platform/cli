package seccmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

// maxRepositoryPages bounds the pages of a repository search, so that a server that repeats pages cannot loop.
const maxRepositoryPages = 20

// monitoredRepository returns the enrolled repository of the organisation that has the owner/name repo, and false
// when the completed search has no unique match.
func monitoredRepository(ctx context.Context, c *api.Client, repo string) (models.ModelsRepositoryPublic, bool, error) {
	owner, name := "", repo
	if i := strings.LastIndex(repo, "/"); i >= 0 {
		owner, name = repo[:i], repo[i+1:]
	}

	var matches []models.ModelsRepositoryPublic
	in := api.ListAdminRepositoriesInput{Search: &name}
	for range maxRepositoryPages {
		page, err := c.ListAdminRepositories(ctx, in)
		if err != nil {
			return models.ModelsRepositoryPublic{}, false, fmt.Errorf("list repositories: %w", err)
		}
		for _, r := range page.Repositories {
			if r.IsEnrolled && strings.EqualFold(r.Repository, name) && (owner == "" || strings.EqualFold(r.Owner, owner)) {
				matches = append(matches, r)
			}
		}
		if page.NextToken == "" {
			if len(matches) != 1 {
				return models.ModelsRepositoryPublic{}, false, nil
			}
			return matches[0], true, nil
		}
		in.NextToken = &page.NextToken
	}

	return models.ModelsRepositoryPublic{}, false, fmt.Errorf("repository lookup is incomplete: more results are available after %d pages", maxRepositoryPages)
}

// notMonitored is the message for a repository from the git remote that the organisation does not monitor.
func notMonitored(repo, alternative string) string {
	return fmt.Sprintf("%s (from the git remote) is not a monitored repository in this organisation, so Nullify has no findings for it. %s", repo, alternative)
}
