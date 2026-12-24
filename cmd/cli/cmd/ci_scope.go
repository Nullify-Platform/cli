package cmd

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/spf13/cobra"
)

// Errors for a repository scope the gate and the report cannot use.
var (
	errNoRepositoryScope = errors.New(
		"cannot tell which repository to check: set --repository-id to the repository's ID at its git provider, " +
			"its Nullify ID or owner/name, run the command inside a git checkout, " +
			"or pass --all-repositories to count every repository " +
			"(the ID is detected in GitHub Actions, GitLab CI, Bitbucket Pipelines and Azure Pipelines)",
	)
	errInvalidRepositoryID        = errors.New("invalid repository ID")
	errConflictingRepositoryScope = errors.New("--repository-id and --all-repositories cannot be used together")
)

// repositoryScope is the repository whose findings the gate and the report
// count, or every repository.
type repositoryScope struct {
	all bool
	// id is the repository's ID at its git provider.
	id string
	// source names where the ID came from: the flag, a CI variable or the git
	// remote.
	source string
	// providerParams are the query parameters that narrow a list route to
	// the repository on the server.
	providerParams []string
	// lookup is a Nullify ID or a repository name that the API must resolve
	// to the git provider's ID before the scope can be used.
	lookup string
	// notScanned are the scanners that Nullify does not run on the repository.
	notScanned []string
	// scans tells which of the scanners that do run have finished a scan.
	scans scanStates
}

// providerParamNames maps a git provider to the request parameter that names
// one of its repositories. GitLab has none on the per-scanner routes.
var providerParamNames = map[ci.GitProvider]string{
	ci.GitProviderGitHub:    "githubRepositoryId",
	ci.GitProviderBitbucket: "bitbucketRepositoryId",
	ci.GitProviderAzure:     "azureRepositoryId",
}

// scopeFromFlags resolves the repository scope of a CI command from its
// flags and the CI platform it runs under.
func scopeFromFlags(cmd *cobra.Command) (repositoryScope, error) {
	id, _ := cmd.Flags().GetString("repository-id")
	all, _ := cmd.Flags().GetBool("all-repositories")
	detect := func() (ci.RepositoryID, bool) { return ci.DetectRepositoryID(ci.Default()) }
	return resolveRepositoryScope(id, cmd.Flags().Changed("repository-id"), all, detect, lib.DetectRepoFullNameFromGit)
}

// resolveRepositoryScope picks the scope: --all-repositories, then
// --repository-id, then the repository ID the CI platform exposes, then the
// repository of the git remote. With none of them it fails, rather than
// counting every repository's findings in one repository's pipeline. A
// Nullify ID or a name is kept as a lookup for the API to resolve.
func resolveRepositoryScope(
	id string,
	idSet bool,
	all bool,
	detect func() (ci.RepositoryID, bool),
	remote func() string,
) (repositoryScope, error) {
	switch {
	case all && idSet:
		return repositoryScope{}, errConflictingRepositoryScope
	case all:
		return repositoryScope{all: true}, nil
	case idSet:
		value := normalizeRepositoryID(id)
		if isNullifyID(value) || (isRepositoryName(value) && !looksLikeProviderID(value)) {
			return repositoryScope{lookup: value, source: "--repository-id"}, nil
		}
		return explicitRepositoryScope(id)
	}
	if detected, ok := detect(); ok {
		return detectedRepositoryScope(detected)
	}
	if name := remote(); name != "" {
		return repositoryScope{lookup: name, source: "git remote"}, nil
	}
	return repositoryScope{}, errNoRepositoryScope
}

// looksLikeProviderID reports a value of only digits, or of hex digits and dashes with a dash, which is meant as a
// git provider's ID even when it is malformed.
func looksLikeProviderID(value string) bool {
	if strings.Trim(value, "0123456789") == "" {
		return true
	}
	return strings.Contains(value, "-") && strings.Trim(strings.ToLower(value), "0123456789abcdef-") == ""
}

// explicitRepositoryScope reads --repository-id. The flag does not say which
// git provider the ID belongs to, so the ID is sent under every provider
// parameter it can be: GitHub IDs are numeric, Bitbucket and Azure IDs are
// UUIDs. The server reads only the parameter of the tenant's own provider.
// Any other value is rejected, because a repository name would match no
// finding and the gate would pass without checking anything.
func explicitRepositoryScope(value string) (repositoryScope, error) {
	id := normalizeRepositoryID(value)
	scope := repositoryScope{id: id, source: "--repository-id"}
	switch {
	case isUUID(id):
		scope.providerParams = []string{"bitbucketRepositoryId", id, "azureRepositoryId", id}
	case isNumericRepositoryID(id):
		scope.providerParams = []string{"githubRepositoryId", id}
	default:
		return repositoryScope{}, fmt.Errorf("%w for --repository-id %q: expected %s", errInvalidRepositoryID, value, repositoryIDKinds)
	}
	return scope, nil
}

func detectedRepositoryScope(detected ci.RepositoryID) (repositoryScope, error) {
	scope := repositoryScope{id: normalizeRepositoryID(detected.ID), source: detected.Source}
	switch detected.Provider {
	case ci.GitProviderGitHub, ci.GitProviderGitLab:
		if !isNumericRepositoryID(scope.id) {
			return repositoryScope{}, fmt.Errorf("%w in %s: expected a positive numeric ID without leading zeros", errInvalidRepositoryID, detected.Source)
		}
	case ci.GitProviderBitbucket, ci.GitProviderAzure:
		if !isUUID(scope.id) {
			return repositoryScope{}, fmt.Errorf("%w in %s: expected a UUID", errInvalidRepositoryID, detected.Source)
		}
	default:
		return repositoryScope{}, fmt.Errorf("%w: unknown provider %q", errInvalidRepositoryID, detected.Provider)
	}
	if name, ok := providerParamNames[detected.Provider]; ok {
		scope.providerParams = []string{name, scope.id}
	}
	return scope, nil
}

// queryParams returns the parameters that narrow a scanner's list route to
// the repository. A scanner whose findings have no repository gets none.
func (s repositoryScope) queryParams(ep scannerEndpoint) []string {
	if s.all || !ep.hasRepository {
		return nil
	}
	params := slices.Clone(s.providerParams)
	if ep.supportsRepositoryIDs {
		params = append(params, "repositoryIds", s.id)
	}
	if len(params) == 0 {
		return nil
	}
	return params
}

// includes reports whether a finding belongs to the scope. The server does
// not narrow every route for every git provider, so the CLI checks each
// finding's repositoryId itself. A finding without one is included, so the
// gate never passes a finding it could not place.
func (s repositoryScope) includes(ep scannerEndpoint, finding json.RawMessage) bool {
	if s.all || !ep.hasRepository {
		return true
	}
	id := findingRepositoryID(finding)
	return id == "" || strings.EqualFold(id, s.id)
}

// findingRepositoryID returns the repository ID of a finding, or nothing when
// it names none.
func findingRepositoryID(finding json.RawMessage) string {
	var fields struct {
		RepositoryID string `json:"repositoryId"`
	}
	if err := json.Unmarshal(finding, &fields); err != nil {
		return ""
	}
	return normalizeRepositoryID(fields.RepositoryID)
}

// uncovered returns the lines that name the scanners whose empty findings
// list says nothing about the repository.
func (s repositoryScope) uncovered() []string {
	var lines []string
	missing := slices.Clone(s.notScanned)
	for _, scanner := range s.scans.unfinished {
		missing = append(missing, scanner+" (no finished scan)")
	}
	if len(missing) > 0 {
		lines = append(lines, "Not scanned, so not covered: "+strings.Join(missing, ", "))
	}
	if len(s.scans.unknown) > 0 {
		lines = append(lines, "No scan state for this token, so maybe not covered: "+strings.Join(s.scans.unknown, ", "))
	}
	return lines
}

// describe names the scope for the command's log.
func (s repositoryScope) describe() string {
	if s.all {
		return "every repository (--all-repositories)"
	}
	return fmt.Sprintf("repository %s (from %s)", s.name(), s.source)
}

// name is the ID at the git provider, or what the operator gave when the
// command did not have to look it up.
func (s repositoryScope) name() string {
	return cmp.Or(s.id, s.lookup)
}

// normalizeRepositoryID trims spaces and the braces Bitbucket puts around
// its UUIDs.
func normalizeRepositoryID(value string) string {
	return strings.Trim(strings.TrimSpace(value), "{}")
}

func isNumericRepositoryID(value string) bool {
	if value == "" || value[0] < '1' || value[0] > '9' {
		return false
	}
	_, err := strconv.ParseInt(value, 10, 64)
	return err == nil
}

// isUUID reports a value in the 8-4-4-4-12 hex form that Bitbucket and Azure
// DevOps use for repository IDs.
func isUUID(value string) bool {
	groups := strings.Split(value, "-")
	lengths := []int{8, 4, 4, 4, 12}
	if len(groups) != len(lengths) {
		return false
	}
	for i, group := range groups {
		if len(group) != lengths[i] || strings.Trim(strings.ToLower(group), "0123456789abcdef") != "" {
			return false
		}
	}
	return true
}
