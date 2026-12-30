package operator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// repositoryScopeFormat is the format of the file that license scope export writes.
const repositoryScopeFormat = "nullify-repository-scope/v1"

const (
	repositoriesPageSize = 100
	maxRepositoriesBytes = 32 << 20
)

// RepositoryScope is the file that license scope export writes. Nullify adds its repositories to the next licence.
type RepositoryScope struct {
	Format       string            `json:"format"`
	InstallID    string            `json:"install_id"`
	CreatedAt    time.Time         `json:"created_at"`
	Repositories []RepositoryGrant `json:"repositories"`
}

// RepositoryGrant is one repository of a licence, by the ids that the install stores. It has the directories that
// the customer chose, or the whole repository.
type RepositoryGrant struct {
	TenantID        string   `json:"tenant_id"`
	RepositoryID    string   `json:"repository_id"`
	Name            string   `json:"name,omitempty"`
	WholeRepository bool     `json:"whole_repository,omitempty"`
	Directories     []string `json:"directories,omitempty"`
}

// apiRepository is one repository of GET /admin/repositories.
type apiRepository struct {
	TenantID     string `json:"tenantId"`
	RepositoryID string `json:"repositoryId"`
	Owner        string `json:"owner"`
	Repository   string `json:"repository"`
	CodePaths    struct {
		Include []string `json:"include"`
	} `json:"codePaths"`
}

func (r apiRepository) name() string { return r.Owner + "/" + r.Repository }

func licenseScopeCommand(s *settings) *cobra.Command {
	var names []string
	var file string
	export := &cobra.Command{
		Use:   "export",
		Short: "Write the repositories of the install and their chosen directories to a file, for a licence that names them",
		Long: "export writes the repositories that the organization of your sign-in connected, with the directories that you\n" +
			"chose for code scanning in each one, to --file. A repository without chosen directories counts whole. Send\n" +
			"the file to Nullify when your contract names repositories or directories: the next licence then holds them.\n" +
			"It reads the API of the install (--host) with your sign-in. The file holds names and ids only. For more than\n" +
			"one organization, sign in to each one and write a file for each.",
		Example: "  nullify selfhosted license scope export --host https://nullify.example.com/api\n" +
			"  nullify selfhosted license scope export --repository example/monorepo --file scope.json",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			state, err := s.installState(cmd.Context())
			if err != nil {
				return err
			}
			repositories, err := s.apiRepositories(cmd.Context())
			if err != nil {
				return err
			}
			grants, err := repositoryGrants(repositories, names)
			if err != nil {
				return err
			}

			scope := RepositoryScope{Format: repositoryScopeFormat, InstallID: state.License.InstallID, CreatedAt: s.now().UTC().Truncate(time.Second), Repositories: grants}
			raw, err := json.MarshalIndent(scope, "", "  ")
			if err != nil {
				return fmt.Errorf("encode the repository scope: %w", err)
			}
			if err := os.WriteFile(file, append(raw, '\n'), 0o600); err != nil {
				return fmt.Errorf("write the repository scope: %w", err)
			}
			return emit(cmd, scope, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "wrote %d repositories of install %s to %s. Send the file to Nullify\n", len(grants), scope.InstallID, file)
				return err
			})
		},
	}
	export.Flags().StringSliceVar(&names, "repository", nil, "write only this repository, as <owner>/<name>; repeat it for more (default every repository)")
	export.Flags().StringVar(&file, "file", "nullify-repository-scope.json", "file to write")

	cmd := &cobra.Command{Use: "scope", Short: "Work with the repositories that a licence names"}
	cmd.AddCommand(export)
	return cmd
}

// repositoryGrants returns the grants of repositories, or of those that names selects, in the order of their names.
func repositoryGrants(repositories []apiRepository, names []string) ([]RepositoryGrant, error) {
	grants := []RepositoryGrant{}
	found := map[string]bool{}
	for _, repository := range repositories {
		if len(names) > 0 && !slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, repository.name()) }) {
			continue
		}
		found[strings.ToLower(repository.name())] = true
		grants = append(grants, RepositoryGrant{
			TenantID:        repository.TenantID,
			RepositoryID:    repository.RepositoryID,
			Name:            repository.name(),
			WholeRepository: len(repository.CodePaths.Include) == 0,
			Directories:     repository.CodePaths.Include,
		})
	}
	for _, name := range names {
		if !found[strings.ToLower(name)] {
			return nil, fmt.Errorf("%w: the install has no repository %s. Give the name as <owner>/<name>, as the web app shows it", ErrInvalidOption, name)
		}
	}
	slices.SortFunc(grants, func(a, b RepositoryGrant) int { return strings.Compare(a.Name, b.Name) })
	return grants, nil
}

// apiRepositories reads every repository of the organization of the sign-in.
func (s *settings) apiRepositories(ctx context.Context) ([]apiRepository, error) {
	var repositories []apiRepository
	next := ""
	for {
		query := url.Values{"limit": {strconv.Itoa(repositoriesPageSize)}}
		if next != "" {
			query.Set("nextToken", next)
		}
		var page struct {
			Repositories []apiRepository `json:"repositories"`
			NextToken    string          `json:"nextToken"`
		}
		if err := s.getAPI(ctx, query, &page, "admin", "repositories"); err != nil {
			return nil, err
		}
		repositories = append(repositories, page.Repositories...)
		if page.NextToken == "" || page.NextToken == next {
			return repositories, nil
		}
		next = page.NextToken
	}
}

// getAPI reads one path of the API of the install at s.g.host into out. It follows no redirect, so the token goes to
// no other address.
func (s *settings) getAPI(ctx context.Context, query url.Values, out any, path ...string) error {
	credentials := s.opts.API
	if credentials == nil {
		credentials = defaultAPICredentials
	}
	base, token, err := credentials(ctx, s.g.host)
	if err != nil {
		return err
	}
	endpoint, err := url.JoinPath(base, path...)
	if err != nil {
		return fmt.Errorf("%w: API address %q: %w", ErrInvalidOption, base, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRepositoriesBytes))
	if err != nil {
		return fmt.Errorf("GET %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		message, code := apiErrorDetail(body)
		err := fmt.Errorf("GET %s: %s: %s", endpoint, resp.Status, firstNonEmpty(message, code, "no detail"))
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("%w: %w", ErrAPIAuth, err)
		}
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode GET %s: %w", endpoint, err)
	}
	return nil
}

// grants returns the repositories that the licence names, from the roster beside its signed payload. The CLI does
// not verify them: the release does.
func (b LicenseBundle) grants() ([]RepositoryGrant, error) {
	var document struct {
		Roster string `json:"roster"`
	}
	if err := json.Unmarshal(b.License, &document); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
	}
	if document.Roster == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(document.Roster)
	if err != nil {
		return nil, fmt.Errorf("%w: roster: %w", ErrLicenseInvalid, err)
	}
	var grants []RepositoryGrant
	if err := json.Unmarshal(raw, &grants); err != nil {
		return nil, fmt.Errorf("%w: roster: %w", ErrLicenseInvalid, err)
	}
	return grants, nil
}

// warnUnknownRepositories warns when the install has none of the repositories that the licence names, because it
// then scans nothing. It needs the address of the API (--host or the install profile). A first install has no
// repository yet.
func (s *settings) warnUnknownRepositories(ctx context.Context, k *kube, bundle LicenseBundle) {
	grants, err := bundle.grants()
	if err == nil && (len(grants) == 0 || s.g.host == "") {
		return
	}
	var repositories []apiRepository
	if err == nil {
		repositories, err = s.apiRepositories(ctx)
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: the licence names %d repositories, and nothing checked that the install has them: %v\n", len(grants), err)
		return
	}

	known := map[[2]string]bool{}
	for _, repository := range repositories {
		known[[2]string{repository.TenantID, repository.RepositoryID}] = true
	}
	if !slices.ContainsFunc(grants, func(grant RepositoryGrant) bool { return known[[2]string{grant.TenantID, grant.RepositoryID}] }) {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: the licence names %d repositories, and the organization of your sign-in has none of them, so no scan of its repositories starts. "+
			"Send Nullify the file of nullify selfhosted license scope export\n", len(grants))
	}
}
