package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
)

// Errors for a repository whose empty findings list says nothing about its
// code.
var (
	errRepositoryHidden     = errors.New("not among the repositories this token can read")
	errRepositoryNotScanned = errors.New("not scanned by Nullify")
	errRepositoryCheck      = errors.New("cannot check that Nullify monitors the repository")
)

// repositoryCoverage tells which findings Nullify looks for in a repository.
type repositoryCoverage struct {
	code    bool
	secrets bool
}

// covers reports whether Nullify scans the repository for ep's findings. A
// scanner whose findings have no repository does not depend on it.
func (c repositoryCoverage) covers(ep scannerEndpoint) bool {
	switch {
	case !ep.hasRepository:
		return true
	case ep.name == "secrets":
		return c.secrets
	default:
		return c.code
	}
}

// coverageOf reads the effective scan scope. A server that does not send it
// has only the enrolment, which does not tell code from secrets scanning.
func coverageOf(repo models.ModelsRepositoryPublic) repositoryCoverage {
	if repo.ScanScope != nil {
		return repositoryCoverage{code: repo.ScanScope.Code.InScope, secrets: repo.ScanScope.Secrets.InScope}
	}
	excluded := repo.Excluded != nil && *repo.Excluded
	secrets := repo.SecretsEnrolled != nil && *repo.SecretsEnrolled
	return repositoryCoverage{
		code:    repo.IsEnrolled && !excluded,
		secrets: (repo.IsEnrolled || secrets) && !excluded,
	}
}

// resolveMonitored returns the scope of a repository that Nullify scans for
// the findings of endpoints. An unknown repository has an empty findings
// list, as a clean one has, so the command must refuse it. It writes to
// warnings what the result does not cover. The repository does not matter
// when no scanner of endpoints reads one.
func (s repositoryScope) resolveMonitored(
	ctx context.Context, c *api.Client, endpoints []scannerEndpoint, warnings io.Writer,
) (repositoryScope, error) {
	scoped := slices.DeleteFunc(slices.Clone(endpoints), func(ep scannerEndpoint) bool { return !ep.hasRepository })
	if s.all || (s.lookup == "" && len(scoped) == 0) {
		return s, nil
	}

	resolved, err := s.resolveLookup(ctx, c)
	if errors.Is(err, errRepositoryNotMonitored) || errors.Is(err, errUnknownRepositoryID) {
		return repositoryScope{}, unmonitoredError(ctx, c, fmt.Sprintf("%s (from %s)", s.lookup, s.source))
	}
	if err != nil {
		return repositoryScope{}, repositoryReadError(err)
	}

	repo, found, err := findRepository(ctx, c, resolved.id)
	if err != nil {
		return repositoryScope{}, repositoryReadError(err)
	}
	if !found {
		return repositoryScope{}, unmonitoredError(ctx, c, fmt.Sprintf("%s (from %s)", resolved.id, resolved.source))
	}

	name := repo.Owner + "/" + repo.Repository
	coverage := coverageOf(repo)
	var missing []string
	for _, ep := range scoped {
		if !coverage.covers(ep) {
			missing = append(missing, ep.name)
		}
	}
	if len(missing) > 0 && len(missing) == len(scoped) {
		return repositoryScope{}, usageError(
			"repository %s is %w for %s, so an empty result would not mean that it is clean: turn on scanning for the repository in Nullify, wait for its first scan, then run this command again",
			name, errRepositoryNotScanned, strings.Join(missing, ", "))
	}
	if len(missing) > 0 {
		_, _ = fmt.Fprintf(warnings, "Warning: Nullify does not scan %s for %s, so the result does not cover them\n", name, strings.Join(missing, ", "))
	}
	if repo.Timestamp == "" && len(scoped) > 0 {
		_, _ = fmt.Fprintf(warnings, "Warning: the server shows no finished scan of the default branch of %s, so its findings may still be missing\n", name)
	}
	return resolved, nil
}

// findRepository reads the repository with the git provider's ID. A Bitbucket
// UUID can be stored with or without braces. A server that does not know the
// ids filter returns every repository, so each row is compared.
func findRepository(ctx context.Context, c *api.Client, id string) (models.ModelsRepositoryPublic, bool, error) {
	ids := []string{id}
	if isUUID(id) {
		lower := strings.ToLower(id)
		ids = append(ids, "{"+id+"}", lower, "{"+lower+"}")
		slices.Sort(ids)
		ids = slices.Compact(ids)
	}
	archived := true
	repos, err := pageAdminRepositories(ctx, c, api.ListAdminRepositoriesInput{Ids: ids, IncludeArchived: &archived})
	if err != nil {
		return models.ModelsRepositoryPublic{}, false, err
	}
	i := slices.IndexFunc(repos, func(repo models.ModelsRepositoryPublic) bool {
		return strings.EqualFold(normalizeRepositoryID(repo.RepositoryID), id)
	})
	if i < 0 {
		return models.ModelsRepositoryPublic{}, false, nil
	}
	return repos[i], true, nil
}

// unmonitoredError explains why the server did not return the repository. The
// server gives a token that is limited to teams the same answer for a
// repository of another team as for an unknown one.
func unmonitoredError(ctx context.Context, c *api.Client, repository string) error {
	access, err := c.ListAdminAccessMe(ctx, api.ListAdminAccessMeInput{})
	switch {
	case err != nil:
		return usageError(
			"repository %s is %w, or this token cannot read it, so there is no result: connect the repository and turn on its scanning in Nullify, or use a token that can read it. Whether the token is limited to teams could not be read: %w",
			repository, errRepositoryNotMonitored, err)
	case access.TeamScopeEnabled != nil && *access.TeamScopeEnabled:
		return usageError(
			"repository %s is %w, so there is no result: the token reads only the repositories of its teams. Use a token that is not limited to teams, or make one of its teams an owner of the repository in Nullify. If the repository is not in Nullify yet, connect it first",
			repository, errRepositoryHidden)
	default:
		return usageError(
			"repository %s is %w in this organization, so there is no result: connect the repository and turn on its scanning in Nullify, then check it with 'nullify repos -o table'",
			repository, errRepositoryNotMonitored)
	}
}

// repositoryReadError gives a failed repository lookup the exit code of a
// failed findings request.
func repositoryReadError(err error) error {
	var apiErr *apierror.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden:
		return authError("%w: the token does not have the config:read permission, which reads the repository list. Add config:read to the permissions of the service account that the token belongs to, or use a token whose role is viewer, editor or admin: %w", errRepositoryCheck, err)
	case isAccessDenied(err):
		return authError("%w: the server did not accept the token. Check that it is valid and not expired: %w", errRepositoryCheck, err)
	default:
		return networkError("%w: %w", errRepositoryCheck, err)
	}
}
