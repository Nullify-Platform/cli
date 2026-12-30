package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var reposCmd = &cobra.Command{
	Use:     "repos",
	Short:   "List monitored repositories",
	Long:    "List every monitored repository. The command reads all pages of the listing.",
	Example: "  nullify repos\n  nullify repos -o table",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return err
		}
		apiClient := authCtx.APIClient()

		result, err := listAllRepositories(ctx, apiClient)
		if err != nil {
			return err
		}

		if output.Format(cmd) == "table" {
			monitored, err := listAdminRepositories(ctx, apiClient, "")
			if err != nil {
				return err
			}
			data, err := json.Marshal(repositoryRows(result, monitored))
			if err != nil {
				return err
			}
			return output.PrintTable(cmd, data, reposTable)
		}

		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if err := output.Print(cmd, data); err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), string(data))
		}
		return nil
	},
}

// reposTable shows one repository a row in the table format.
var reposTable = output.Table{
	Columns: []output.Column{
		{Header: "name", Fields: []string{"name"}},
		{Header: "provider id", Fields: []string{"providerId"}, Width: 40},
		{Header: "nullify id", Fields: []string{"nullifyId"}, Width: 26},
		{Header: "monitored", Fields: []string{"monitored"}},
	},
}

// repositoryRow is one row of the repos table.
type repositoryRow struct {
	Name       string `json:"name"`
	ProviderID string `json:"providerId"`
	NullifyID  string `json:"nullifyId"`
	Monitored  string `json:"monitored"`
}

// repositoryRows joins the repository listing, which has the Nullify IDs, with the monitored repositories, which
// have the owners and the enrolment, on the git provider's repository ID.
func repositoryRows(listing *models.EndpointsGetRepositoriesOutput, monitored []models.ModelsRepositoryPublic) []repositoryRow {
	byProviderID := map[string]models.ModelsRepositoryPublic{}
	for _, repo := range monitored {
		byProviderID[repo.RepositoryID] = repo
	}

	rows := make([]repositoryRow, 0, len(listing.Repositories))
	for _, repo := range listing.Repositories {
		row := repositoryRow{Monitored: "no"}
		if repo.ID != nil {
			row.NullifyID = *repo.ID
			row.ProviderID = listing.RepositoryIds[*repo.ID]
		}
		if repo.Name != nil {
			row.Name = *repo.Name
		}
		if known, ok := byProviderID[row.ProviderID]; ok && row.ProviderID != "" {
			if known.Owner != "" {
				row.Name = known.Owner + "/" + known.Repository
			}
			if known.IsEnrolled {
				row.Monitored = "yes"
			}
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(a, b repositoryRow) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return rows
}

// listAllRepositories reads every page of GET /context/repositories, which
// returns 100 repositories a page by default, and returns them as one page
// with no next token.
func listAllRepositories(ctx context.Context, c *api.Client) (*models.EndpointsGetRepositoriesOutput, error) {
	all := &models.EndpointsGetRepositoriesOutput{}
	seen := map[string]bool{}
	var token *string
	for {
		page, err := c.ListContextRepositories(ctx, api.ListContextRepositoriesInput{NextToken: token})
		if err != nil {
			return nil, err
		}
		all = appendRepositoryPage(all, page)

		next := page.NextToken
		if next == "" {
			return all, nil
		}
		if seen[next] {
			return nil, fmt.Errorf("listing repositories: the server repeated page token %q", next)
		}
		seen[next] = true
		token = &next
	}
}

// appendRepositoryPage returns a new listing with page added to all.
func appendRepositoryPage(
	all, page *models.EndpointsGetRepositoriesOutput,
) *models.EndpointsGetRepositoriesOutput {
	repositories := make([]models.RepocontextRepoContext, 0, len(all.Repositories)+len(page.Repositories))
	repositories = append(repositories, all.Repositories...)
	repositories = append(repositories, page.Repositories...)

	var ids map[string]string
	if len(all.RepositoryIds)+len(page.RepositoryIds) > 0 {
		ids = make(map[string]string, len(all.RepositoryIds)+len(page.RepositoryIds))
		maps.Copy(ids, all.RepositoryIds)
		maps.Copy(ids, page.RepositoryIds)
	}

	return &models.EndpointsGetRepositoriesOutput{
		Repositories:  repositories,
		RepositoryIds: ids,
		NumItems:      len(repositories),
		Version:       page.Version,
	}
}

var reposCurrentCmd = &cobra.Command{
	Use:   "current",
	Short: "Show the repository of the git remote",
	Long: "Read the origin remote of a git checkout, and show the repository as Nullify stores it, with its ID and whether it is monitored. " +
		"If the server cannot be asked, 'monitored' is absent and 'error' says why.",
	Example: "  nullify repos current\n  nullify repos current --path ../payments -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("path")
		dir, err := filepath.Abs(path)
		if err != nil {
			return usageError("%w: %w", errNoRemote, err)
		}
		name := lib.DetectRepoFullNameIn(dir)
		if name == "" {
			return usageError("%w in %s", errNoRemote, dir)
		}

		data, err := json.Marshal(currentRepositoryOf(cmd.Context(), name))
		if err != nil {
			return err
		}
		return output.Print(cmd, data)
	},
}

// currentRepository is the result of 'nullify repos current'.
type currentRepository struct {
	Repository   string `json:"repository"`
	RepositoryID string `json:"repositoryId,omitempty"`
	Monitored    *bool  `json:"monitored,omitempty"`
	Error        string `json:"error,omitempty"`
}

// currentRepositoryOf looks up the owner/name of a git remote. A monitored repository has the spelling that Nullify
// stores, because a findings filter compares it exactly.
func currentRepositoryOf(ctx context.Context, name string) currentRepository {
	current := currentRepository{Repository: name}
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		current.Error = err.Error()
		return current
	}
	repos, err := listAdminRepositories(ctx, authCtx.APIClient(), name[strings.LastIndex(name, "/")+1:])
	if err != nil {
		current.Error = err.Error()
		return current
	}

	repo, monitored := monitoredRepository(repos, name)
	current.Monitored = &monitored
	if monitored {
		current.RepositoryID = repo.RepositoryID
		current.Repository = repo.Owner + "/" + repo.Repository
	}
	return current
}

func init() {
	reposCurrentCmd.Flags().String("path", ".", "Folder inside the git checkout")
	reposCmd.AddCommand(reposCurrentCmd)
	rootCmd.AddCommand(reposCmd)
}

// Errors for a repository the CLI cannot resolve to its git provider's ID.
var (
	errRepositoryNotMonitored = errors.New("not a monitored repository")
	errUnknownRepositoryID    = errors.New("no repository has this Nullify ID")
	errNoRemote               = errors.New("cannot read a git remote named origin")
	errNoRepository           = errors.New(
		"cannot tell which repository to use: pass --repository-id, or run the command inside a git checkout of the repository",
	)
)

// repositoryIDKinds names the values that --repository-id accepts.
const repositoryIDKinds = "the git provider's repository ID (such as a numeric ID or UUID), " +
	"the Nullify repository ID that 'nullify repos' shows (26 characters), or owner/name"

// repositoryRef is a --repository-id value or a repository detected from the git remote, before it is resolved to
// the git provider's repository ID.
type repositoryRef struct {
	value string
	// source names where the value came from, such as "--repository-id" or "git remote".
	source string
}

// repositoryRefFromFlag returns the repository that a command reads: the --repository-id flag, or else the
// repository of the git remote of the working directory.
func repositoryRefFromFlag(cmd *cobra.Command, detect func() string) (repositoryRef, error) {
	value, _ := cmd.Flags().GetString("repository-id")
	value = normalizeRepositoryID(value)
	if value != "" {
		if !isProviderRepositoryID(value) && !isNullifyID(value) && (!isRepositoryName(value) || looksLikeProviderID(value)) {
			return repositoryRef{}, usageError("%w for --repository-id %q: expected %s", errInvalidRepositoryID, value, repositoryIDKinds)
		}
		return repositoryRef{value: value, source: "--repository-id"}, nil
	}
	if detected := detect(); detected != "" {
		return repositoryRef{value: detected, source: "git remote"}, nil
	}
	return repositoryRef{}, usageError("%w", errNoRepository)
}

// resolveRepositoryID returns the ID used by the scan and SBOM APIs. An explicit bare ID goes to the server as given.
// A Nullify ID is looked up in the repository listing, and an owner/name in the monitored repositories.
func resolveRepositoryID(ctx context.Context, c *api.Client, ref repositoryRef) (string, error) {
	switch {
	case isProviderRepositoryID(ref.value):
		return ref.value, nil
	case isNullifyID(ref.value):
		listing, err := listAllRepositories(ctx, c)
		if err != nil {
			return "", err
		}
		if id := listing.RepositoryIds[ref.value]; id != "" {
			return id, nil
		}
		return "", withExitCode(1, fmt.Errorf("%w: %s (from %s), expected %s", errUnknownRepositoryID, ref.value, ref.source, repositoryIDKinds))
	case ref.source == "--repository-id" && !strings.Contains(ref.value, "/"):
		return ref.value, nil
	default:
		repos, err := listAdminRepositories(ctx, c, ref.value[strings.LastIndex(ref.value, "/")+1:])
		if err != nil {
			return "", err
		}
		repo, ok := monitoredRepository(repos, ref.value)
		if !ok {
			return "", withExitCode(1, fmt.Errorf("%s (from %s) is %w in this organization, see 'nullify repos'%s", ref.value, ref.source, errRepositoryNotMonitored, sameNameHint(repos, ref.value)))
		}
		return repo.RepositoryID, nil
	}
}

// monitoredRepository returns the enrolled repository that name matches. A bare name must match one repository
// only; owner/name must match the owner too.
func monitoredRepository(repos []models.ModelsRepositoryPublic, name string) (models.ModelsRepositoryPublic, bool) {
	owner, bare := "", name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		owner, bare = name[:i], name[i+1:]
	}

	var matches []models.ModelsRepositoryPublic
	for _, repo := range repos {
		if !repo.IsEnrolled || !strings.EqualFold(repo.Repository, bare) {
			continue
		}
		if owner != "" && !strings.EqualFold(repo.Owner, owner) {
			continue
		}
		matches = append(matches, repo)
	}
	if len(matches) != 1 {
		return models.ModelsRepositoryPublic{}, false
	}
	return matches[0], true
}

// sameNameHint lists at most five monitored repositories that have the bare name of name and another owner.
func sameNameHint(repos []models.ModelsRepositoryPublic, name string) string {
	bare := name[strings.LastIndex(name, "/")+1:]
	var same []string
	for _, repo := range repos {
		if repo.IsEnrolled && strings.EqualFold(repo.Repository, bare) && len(same) < 5 {
			same = append(same, fmt.Sprintf("%s/%s (%s)", repo.Owner, repo.Repository, repo.RepositoryID))
		}
	}
	if len(same) == 0 {
		return ""
	}
	return ". Monitored repositories with the same name, which --repository-id can select: " + strings.Join(same, ", ")
}

// listAdminRepositories reads every page of GET /admin/repositories that matches search. An empty search lists every
// repository.
func listAdminRepositories(ctx context.Context, c *api.Client, search string) ([]models.ModelsRepositoryPublic, error) {
	in := api.ListAdminRepositoriesInput{}
	if search != "" {
		in.Search = &search
	}
	return pageAdminRepositories(ctx, c, in)
}

// pageAdminRepositories reads every page of GET /admin/repositories that in selects.
func pageAdminRepositories(ctx context.Context, c *api.Client, in api.ListAdminRepositoriesInput) ([]models.ModelsRepositoryPublic, error) {
	var all []models.ModelsRepositoryPublic
	seen := map[string]bool{}
	for {
		page, err := c.ListAdminRepositories(ctx, in)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Repositories...)

		next := page.NextToken
		if next == "" || len(page.Repositories) == 0 {
			return all, nil
		}
		if seen[next] {
			return nil, fmt.Errorf("listing repositories: the server repeated page token %q", next)
		}
		seen[next] = true
		in.NextToken = &next
	}
}

// isProviderRepositoryID reports a GitHub or GitLab numeric ID, or a Bitbucket or Azure UUID.
func isProviderRepositoryID(value string) bool {
	return isNumericRepositoryID(value) || isUUID(value)
}

// isNullifyID reports a 26-character ULID, the form of the IDs that Nullify gives repositories.
func isNullifyID(value string) bool {
	if len(value) != 26 || value[0] > '7' {
		return false
	}
	return strings.Trim(strings.ToUpper(value), "0123456789ABCDEFGHJKMNPQRSTVWXYZ") == ""
}

// isRepositoryName reports a repository name or a path such as owner/name or group/subgroup/name. A path can have
// the spaces of an Azure DevOps project and the ~ of a Bitbucket Data Center user.
func isRepositoryName(value string) bool {
	allowed := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
	if strings.Contains(value, "/") {
		allowed += " ~"
	}
	for part := range strings.SplitSeq(value, "/") {
		if part == "" || strings.Trim(part, allowed) != "" {
			return false
		}
	}
	return true
}
