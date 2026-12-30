package cmd

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// testAPIClient returns an API client that sends every request to handler.
func testAPIClient(t *testing.T, handler http.HandlerFunc) *api.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := api.NewClient("acme.nullify.ai", "token", nil, api.WithHTTPClient(srv.Client()))
	c.BaseURL = srv.URL
	return c
}

func TestListAllRepositoriesFollowsNextToken(t *testing.T) {
	pages := map[string]string{
		"":   `{"repositories":[{"id":"c1","name":"api"},{"id":"c2","name":"web"}],"repositoryIds":{"c1":"r1","c2":"r2"},"nextToken":"t1","numItems":2,"version":"1"}`,
		"t1": `{"repositories":[{"id":"c3","name":"worker"}],"repositoryIds":{"c3":"r3"},"nextToken":"","numItems":1,"version":"1"}`,
	}
	var tokens []string
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/context/repositories", r.URL.Path)
		token := r.URL.Query().Get("nextToken")
		tokens = append(tokens, token)
		_, _ = fmt.Fprint(w, pages[token])
	})

	got, err := listAllRepositories(context.Background(), c)
	require.NoError(t, err)
	require.Equal(t, []string{"", "t1"}, tokens)
	require.Len(t, got.Repositories, 3)
	require.Equal(t, "worker", *got.Repositories[2].Name)
	require.Equal(t, map[string]string{"c1": "r1", "c2": "r2", "c3": "r3"}, got.RepositoryIds)
	require.Equal(t, 3, got.NumItems)
	require.Empty(t, got.NextToken)
}

func TestListAllRepositoriesSinglePage(t *testing.T) {
	calls := 0
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = fmt.Fprint(w, `{"repositories":[],"nextToken":"","numItems":0}`)
	})

	got, err := listAllRepositories(context.Background(), c)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Empty(t, got.Repositories)
	require.Equal(t, 0, got.NumItems)
}

func TestListAllRepositoriesStopsOnARepeatedToken(t *testing.T) {
	calls := 0
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = fmt.Fprint(w, `{"repositories":[{"id":"c1"}],"nextToken":"same","numItems":1}`)
	})

	_, err := listAllRepositories(context.Background(), c)
	require.ErrorContains(t, err, "repeated")
	require.Equal(t, 2, calls)
}

func TestListAllRepositoriesReturnsAPageError(t *testing.T) {
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("nextToken") == "t1" {
			http.Error(w, `{"message":"invalid cursor"}`, http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprint(w, `{"repositories":[{"id":"c1"}],"nextToken":"t1","numItems":1}`)
	})

	_, err := listAllRepositories(context.Background(), c)
	require.Error(t, err)
}

func TestResolveRepositoryID(t *testing.T) {
	listing := `{"repositories":[{"id":"01HK153X00YBBXKH0A9551AJWF","name":"go-webapp-sample"}],"repositoryIds":{"01HK153X00YBBXKH0A9551AJWF":"200000001"},"nextToken":""}`
	monitored := `{"repositories":[` +
		`{"owner":"acme","repository":"go-webapp-sample","repositoryId":"200000001","isEnrolled":true},` +
		`{"owner":"acme","repository":"orders-api","repositoryId":"77","isEnrolled":false},` +
		`{"owner":"other","repository":"go-webapp-sample","repositoryId":"88","isEnrolled":true}],"nextToken":""}`
	tests := []struct {
		name    string
		ref     repositoryRef
		want    string
		wantErr error
	}{
		{name: "a provider id is used as it is", ref: repositoryRef{value: "200000001", source: "--repository-id"}, want: "200000001"},
		{name: "an explicit opaque ID is used as it is", ref: repositoryRef{value: "repo-123", source: "--repository-id"}, want: "repo-123"},
		{name: "a nullify id is looked up", ref: repositoryRef{value: "01HK153X00YBBXKH0A9551AJWF", source: "--repository-id"}, want: "200000001"},
		{name: "an unknown nullify id never gives an empty scope", ref: repositoryRef{value: "01HK153X00ZZZZZZZZZZZZZZZZ", source: "--repository-id"}, wantErr: errUnknownRepositoryID},
		{name: "owner and name pick one repository", ref: repositoryRef{value: "acme/go-webapp-sample", source: "git remote"}, want: "200000001"},
		{name: "a detected bare name that two owners use is not guessed", ref: repositoryRef{value: "go-webapp-sample", source: "git remote"}, wantErr: errRepositoryNotMonitored},
		{name: "a repository that is not enrolled", ref: repositoryRef{value: "acme/orders-api", source: "git remote"}, wantErr: errRepositoryNotMonitored},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, map[string]string{"/context/repositories": listing, "/admin/repositories": monitored}[r.URL.Path])
			})

			got, err := resolveRepositoryID(context.Background(), c, tt.ref)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRepositoryRefFromFlag(t *testing.T) {
	tests := []struct {
		name     string
		flag     string
		detected string
		want     repositoryRef
		wantErr  error
	}{
		{name: "a provider id", flag: "200000001", want: repositoryRef{value: "200000001", source: "--repository-id"}},
		{name: "an opaque ID", flag: "repo-123", want: repositoryRef{value: "repo-123", source: "--repository-id"}},
		{name: "a nullify id", flag: "01HK153X00YBBXKH0A9551AJWF", want: repositoryRef{value: "01HK153X00YBBXKH0A9551AJWF", source: "--repository-id"}},
		{name: "an Azure DevOps project with a space", flag: "My Project/app", want: repositoryRef{value: "My Project/app", source: "--repository-id"}},
		{name: "owner and name", flag: "acme/app", want: repositoryRef{value: "acme/app", source: "--repository-id"}},
		{name: "the git remote when the flag is not set", detected: "acme/app", want: repositoryRef{value: "acme/app", source: "git remote"}},
		{name: "no flag and no git remote", wantErr: errNoRepository},
		{name: "a malformed uuid", flag: "0f1e2d3c-aaaa", wantErr: errInvalidRepositoryID},
		{name: "text with a space", flag: "acme app", wantErr: errInvalidRepositoryID},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "test"}
			cmd.Flags().String("repository-id", "", "")
			require.NoError(t, cmd.Flags().Set("repository-id", tt.flag))

			got, err := repositoryRefFromFlag(cmd, func() string { return tt.detected })

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRepositoryRows(t *testing.T) {
	name := func(s string) *string { return &s }
	listing := &models.EndpointsGetRepositoriesOutput{
		Repositories: []models.RepocontextRepoContext{
			{ID: name("01B"), Name: name("web")},
			{ID: name("01A"), Name: name("api")},
			{ID: name("01C"), Name: name("old")},
		},
		RepositoryIds: map[string]string{"01A": "11", "01B": "22", "01C": "33"},
	}
	monitored := []models.ModelsRepositoryPublic{
		{Owner: "acme", Repository: "api", RepositoryID: "11", IsEnrolled: true},
		{Owner: "acme", Repository: "web", RepositoryID: "22", IsEnrolled: false},
	}

	got := repositoryRows(listing, monitored)

	require.Equal(t, []repositoryRow{
		{Name: "acme/api", ProviderID: "11", NullifyID: "01A", Monitored: "yes"},
		{Name: "acme/web", ProviderID: "22", NullifyID: "01B", Monitored: "no"},
		{Name: "old", ProviderID: "33", NullifyID: "01C", Monitored: "no"},
	}, got)
}

func TestReposCurrent(t *testing.T) {
	const app = `{"owner":"Payments","repository":"App","repositoryId":"42","isEnrolled":true}`
	unlimited := cleanTenant(http.StatusOK, `{"teamScopeEnabled":false}`)
	tests := []struct {
		name         string
		remote       string
		repositories func(*http.Request) (int, string)
		want         string
		wantErr      error
	}{
		{name: "a monitored repository has its stored name", remote: "https://dev.azure.com/acme/payments/_git/app", repositories: repositoryList(app),
			want: `{"repository":"Payments/App","repositoryId":"42","monitored":true}`},
		{name: "a repository of another owner", remote: "git@github.com:other/app.git", repositories: repositoryList(app),
			want: `{"repository":"other/app","monitored":false}`},
		{name: "no origin", remote: "", repositories: repositoryList(app), wantErr: errNoRemote},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			serveAPI(t, tt.repositories, unlimited)
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[remote \"origin\"]\n\turl = "+tt.remote+"\n"), 0o600))

			out, err := runCI(t, reposCurrentCmd, map[string]string{"path": dir})

			require.ErrorIs(t, err, tt.wantErr)
			require.JSONEq(t, cmp.Or(tt.want, `{}`), cmp.Or(out, `{}`))
		})
	}
}

func TestReposCurrentSaysWhyTheServerDidNotAnswer(t *testing.T) {
	useCIEnv(t)
	serveAPI(t, answer(http.StatusForbidden, `{"error":"forbidden"}`), cleanTenant(http.StatusOK, `{}`))

	got := currentRepositoryOf(t.Context(), "acme/app")

	require.Equal(t, "acme/app", got.Repository)
	require.Nil(t, got.Monitored)
	require.NotEmpty(t, got.Error)
}

func TestSameNameHint(t *testing.T) {
	repo := func(owner, id string, enrolled bool) models.ModelsRepositoryPublic {
		return models.ModelsRepositoryPublic{Owner: owner, Repository: "app", RepositoryID: id, IsEnrolled: enrolled}
	}
	repos := []models.ModelsRepositoryPublic{repo("one", "1", true), repo("two", "2", false), repo("three", "3", true)}

	require.Contains(t, sameNameHint(repos, "other/app"), "one/app (1), three/app (3)")
	require.Empty(t, sameNameHint(repos, "other/web"))
}
