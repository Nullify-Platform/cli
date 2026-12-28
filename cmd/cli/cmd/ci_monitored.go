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

// roleAdmin is the built-in role that the server never limits to teams.
const roleAdmin = "builtin:admin"

// Errors for a repository whose empty findings list says nothing about its
// code.
var (
	errRepositoryHidden     = errors.New("not among the repositories this token can read")
	errRepositoryNotScanned = errors.New("not scanned by Nullify")
	errRepositoryAmbiguous  = errors.New("the name of more than one repository")
	errRepositoryCheck      = errors.New("cannot check that Nullify monitors the repository")
)

// repositoryCoverage tells which findings Nullify looks for in a repository.
type repositoryCoverage struct {
	code    bool
	secrets bool
	// confirmed is false when the server sent no scan scope, so code and
	// secrets come from the enrolment. An older server does not have the scan
	// scope, and any server leaves it out when it could not read it.
	confirmed bool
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

// coverageOf reads the effective scan scope, or else the enrolment. The code
// enrolment counts for secrets too, because only the scan scope tells whether
// secrets scanning has its own selection.
func coverageOf(repo models.ModelsRepositoryPublic) repositoryCoverage {
	if repo.ScanScope != nil {
		return repositoryCoverage{code: repo.ScanScope.Code.InScope, secrets: repo.ScanScope.Secrets.InScope, confirmed: true}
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
	if s.all || len(scoped) == 0 {
		return s, nil
	}

	resolved, repo, err := s.find(ctx, c)
	if err != nil {
		return repositoryScope{}, err
	}

	name := repo.Owner + "/" + repo.Repository
	coverage := coverageOf(repo)
	var running []string
	for _, ep := range scoped {
		if coverage.covers(ep) {
			running = append(running, ep.name)
		} else {
			resolved.notScanned = append(resolved.notScanned, ep.name)
		}
	}
	missing := strings.Join(resolved.notScanned, ", ")
	if len(resolved.notScanned) == len(scoped) {
		return repositoryScope{}, usageError(
			"repository %s is %w for %s, so an empty result would not mean that it is clean: turn on scanning for the repository in Nullify, wait for its first scan, then run this command again",
			name, errRepositoryNotScanned, missing)
	}

	resolved.scans, err = readScanStates(ctx, c, repo, running)
	if err != nil {
		return repositoryScope{}, err
	}
	unfinished := strings.Join(resolved.scans.unfinished, ", ")
	if len(resolved.scans.unfinished) == len(running) {
		return repositoryScope{}, usageError(
			"repository %s has %w for %s, so an empty result would not mean that it is clean. If the first scan still runs, wait for it and run this command again. If not, this shows the last scans and why one did not finish: nullify scan runs --type %s --repository-id %s",
			name, errNoFinishedScan, unfinished, resolved.scans.unfinished[0], resolved.id)
	}

	warn := func(format string, args ...any) { _, _ = fmt.Fprintf(warnings, "Warning: "+format+"\n", args...) }
	if missing != "" {
		warn("Nullify does not scan %s for %s, so the result does not cover them", name, missing)
	}
	if unfinished != "" {
		warn("Nullify has not finished a scan of %s for %s, so the result does not cover them", name, unfinished)
	}
	if len(resolved.scans.unknown) > 0 {
		warn("the server does not show this token whether a scan of %s for %s finished, so the result may not cover them", name, strings.Join(resolved.scans.unknown, ", "))
	}
	if !coverage.confirmed {
		warn("the server did not say which scans are on for %s, so the result can miss a type of finding", name)
	}
	if repo.Timestamp == "" {
		warn("the server shows no finished scan of the default branch of %s, so its findings may still be missing", name)
	}
	switch limited, err := teamLimited(ctx, c); {
	case err != nil:
		warn("could not read whether the token is limited to teams: %v. If it is, findings of %s that belong to other teams are not counted", err, name)
	case limited:
		warn("the token is limited to its teams, so findings of %s that belong to other teams are not counted. Use a token with full access for a complete result", name)
	}
	return resolved, nil
}

// find returns the repository of the scope and the scope with its ID at the
// git provider.
func (s repositoryScope) find(ctx context.Context, c *api.Client) (repositoryScope, models.ModelsRepositoryPublic, error) {
	none := models.ModelsRepositoryPublic{}
	id := s.id
	if isNullifyID(s.lookup) {
		listing, err := listAllRepositories(ctx, c)
		if err != nil {
			return repositoryScope{}, none, repositoryReadError(err)
		}
		if id = normalizeRepositoryID(listing.RepositoryIds[s.lookup]); id == "" {
			return repositoryScope{}, none, unmonitoredError(ctx, c, s, "")
		}
	}

	var found []models.ModelsRepositoryPublic
	var hint string
	var err error
	if id != "" {
		found, err = repositoriesByID(ctx, c, id)
	} else {
		found, hint, err = repositoriesByName(ctx, c, s.lookup)
	}
	switch {
	case err != nil:
		return repositoryScope{}, none, repositoryReadError(err)
	case len(found) == 0:
		return repositoryScope{}, none, unmonitoredError(ctx, c, s, hint)
	case len(found) > 1:
		var ids []string
		for _, repo := range found {
			ids = append(ids, fmt.Sprintf("%s (%s/%s)", repo.RepositoryID, repo.Owner, repo.Repository))
		}
		return repositoryScope{}, none, usageError("%s (from %s) is %w: give one of these with --repository-id: %s", s.lookup, s.source, errRepositoryAmbiguous, strings.Join(ids, ", "))
	case s.lookup == "":
		return s, found[0], nil
	}

	resolved, err := explicitRepositoryScope(found[0].RepositoryID)
	if err != nil {
		return repositoryScope{}, none, withExitCode(ExitUsageError, err)
	}
	resolved.source = s.source + " " + s.lookup
	return resolved, found[0], nil
}

// repositoriesByID returns the repository with the git provider's ID, or
// nothing. A Bitbucket UUID can be stored with or without braces. A server
// that does not know the ids filter returns every repository, so each row is
// compared.
func repositoriesByID(ctx context.Context, c *api.Client, id string) ([]models.ModelsRepositoryPublic, error) {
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
		return nil, err
	}
	i := slices.IndexFunc(repos, func(repo models.ModelsRepositoryPublic) bool {
		return strings.EqualFold(normalizeRepositoryID(repo.RepositoryID), id)
	})
	if i < 0 {
		return nil, nil
	}
	return repos[i : i+1], nil
}

// repositoriesByName returns the repositories that owner/name or a bare name
// matches. Of more than one, it returns those that Nullify scans, if any. hint
// names monitored repositories of other owners when nothing matches.
func repositoriesByName(ctx context.Context, c *api.Client, name string) (found []models.ModelsRepositoryPublic, hint string, err error) {
	slash := strings.LastIndex(name, "/")
	owner, bare := name[:max(slash, 0)], name[slash+1:]
	archived := true
	repos, err := pageAdminRepositories(ctx, c, api.ListAdminRepositoriesInput{Search: &bare, IncludeArchived: &archived})
	if err != nil {
		return nil, "", err
	}

	var matches, scanned []models.ModelsRepositoryPublic
	for _, repo := range repos {
		if !strings.EqualFold(repo.Repository, bare) || (owner != "" && !strings.EqualFold(repo.Owner, owner)) {
			continue
		}
		matches = append(matches, repo)
		if coverage := coverageOf(repo); coverage.code || coverage.secrets {
			scanned = append(scanned, repo)
		}
	}
	if len(scanned) > 0 {
		return scanned, "", nil
	}
	if len(matches) == 0 {
		return nil, sameNameHint(repos, name), nil
	}
	return matches, "", nil
}

// teamLimited reports whether the server shows the token only the
// repositories and findings of its teams.
func teamLimited(ctx context.Context, c *api.Client) (bool, error) {
	access, err := c.ListAdminAccessMe(ctx, api.ListAdminAccessMeInput{})
	if err != nil {
		return false, err
	}
	limited := access.TeamScopeEnabled != nil && *access.TeamScopeEnabled
	return limited && (access.Role == nil || *access.Role != roleAdmin), nil
}

// unmonitoredError explains why the server did not return the repository. The
// server gives a token that is limited to teams the same answer for a
// repository of another team as for an unknown one. hint ends the text.
func unmonitoredError(ctx context.Context, c *api.Client, scope repositoryScope, hint string) error {
	repository := fmt.Sprintf("%s (from %s)", scope.name(), scope.source)
	switch limited, err := teamLimited(ctx, c); {
	case err != nil:
		return usageError(
			"repository %s is %w, or this token cannot read it, so there is no result: connect the repository and turn on its scanning in Nullify, or use a token that can read it. Whether the token is limited to teams could not be read: %w%s",
			repository, errRepositoryNotMonitored, err, hint)
	case limited:
		return usageError(
			"repository %s is %w, so there is no result: the token reads only the repositories of its teams. Use a token that is not limited to teams, or make one of its teams an owner of the repository in Nullify. If the repository is not in Nullify yet, connect it first",
			repository, errRepositoryHidden)
	default:
		return usageError(
			"repository %s is %w in this organization, so there is no result: connect the repository and turn on its scanning in Nullify, then run this command again%s",
			repository, errRepositoryNotMonitored, hint)
	}
}

// repositoryReadError gives a failed repository lookup the exit code of a
// failed findings request.
func repositoryReadError(err error) error {
	var apiErr *apierror.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden:
		return authError("%w: the server refused the repository list. The token probably does not have the config:read permission: add config:read to the permissions of the service account that the token belongs to, or use a token whose role is viewer, editor or admin: %w", errRepositoryCheck, err)
	case isAccessDenied(err):
		return authError("%w: the server did not accept the token. Check that it is valid and not expired: %w", errRepositoryCheck, err)
	default:
		return networkError("%w: %w", errRepositoryCheck, err)
	}
}
