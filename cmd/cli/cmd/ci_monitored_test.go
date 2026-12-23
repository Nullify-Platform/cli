package cmd

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const testRepositoryUUID = "01234567-89ab-cdef-0123-456789abcdef"

func answer(status int, body string) func(*http.Request) (int, string) {
	return func(*http.Request) (int, string) { return status, body }
}

func repositoryList(rows string) func(*http.Request) (int, string) {
	return answer(http.StatusOK, `{"repositories":[`+rows+`]}`)
}

// cleanTenant answers the caller's access with access, the repository listing with one repository, and every
// findings list with an empty page.
func cleanTenant(status int, access string) func(*http.Request) (int, string) {
	bodies := map[string]string{
		"/admin/access/me":      access,
		"/context/repositories": `{"repositories":[],"repositoryIds":{"01HK153X00YBBXKH0A9551AJWF":"42"}}`,
	}
	statuses := map[string]int{"/admin/access/me": status, "/context/repositories": http.StatusOK}
	return func(r *http.Request) (int, string) {
		if body, ok := bodies[r.URL.Path]; ok {
			return statuses[r.URL.Path], body
		}
		return emptyFindings(r)
	}
}

func TestCICommandsRefuseARepositoryWithoutResults(t *testing.T) {
	const (
		scanned     = `"isEnrolled":true,"timestamp":"2026-01-02T03:04:05Z","scanScope":{"code":{"inScope":true},"secrets":{"inScope":true}}`
		notScanned  = `"isEnrolled":false,"timestamp":"","scanScope":{"code":{"inScope":false},"secrets":{"inScope":false}}`
		secretsOnly = `"isEnrolled":false,"timestamp":"2026-01-02T03:04:05Z","scanScope":{"code":{"inScope":false},"secrets":{"inScope":true}}`
		everyRepo   = `"isEnrolled":false,"timestamp":"2026-01-02T03:04:05Z","scanScope":{"code":{"inScope":true},"secrets":{"inScope":true}}`
	)
	repo := func(id, state string) string {
		return `{"owner":"acme","repository":"app","repositoryId":"` + id + `",` + state + `}`
	}
	github := map[string]string{"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY_ID": "42"}
	gitlab := map[string]string{"GITLAB_CI": "true", "CI_PROJECT_ID": "42"}
	bitbucket := map[string]string{"BITBUCKET_BUILD_NUMBER": "3", "BITBUCKET_REPO_UUID": "{" + testRepositoryUUID + "}"}
	azure := map[string]string{"TF_BUILD": "True", "BUILD_REPOSITORY_PROVIDER": "TfsGit", "BUILD_REPOSITORY_ID": testRepositoryUUID}
	byName := map[string]string{"repository-id": "acme/app"}
	unlimited := cleanTenant(http.StatusOK, `{"teamScopeEnabled":false}`)
	limited := cleanTenant(http.StatusOK, `{"teamScopeEnabled":true}`)

	tests := []struct {
		name         string
		env          map[string]string
		flags        map[string]string
		repositories func(*http.Request) (int, string)
		api          func(*http.Request) (int, string)
		exit         int
		wantErr      error
		text         string
		warning      string
	}{
		{name: "github actions, unknown", env: github, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "42 (from GITHUB_REPOSITORY_ID)"},
		{name: "gitlab ci, unknown", env: gitlab, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "42 (from CI_PROJECT_ID)"},
		{name: "bitbucket pipelines, unknown", env: bitbucket, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "(from BITBUCKET_REPO_UUID)"},
		{name: "azure pipelines, unknown", env: azure, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "(from BUILD_REPOSITORY_ID)"},
		{name: "a numeric flag, unknown", flags: map[string]string{"repository-id": "42"}, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "42 (from --repository-id)"},
		{name: "a uuid flag, unknown", flags: map[string]string{"repository-id": testRepositoryUUID}, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "a name, unknown", flags: byName, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "acme/app (from --repository-id)"},
		{name: "a nullify id, unknown", flags: map[string]string{"repository-id": "01HK153X00ZZZZZZZZZZZZZZZZ"}, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "a server that ignores the filter returns other repositories", env: github, repositories: repositoryList(repo("7", scanned)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "known but not scanned", env: github, repositories: repositoryList(repo("42", notScanned)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotScanned, text: "acme/app"},
		{name: "not enrolled on a server without the scan scope", env: github, repositories: repositoryList(repo("42", `"isEnrolled":false`)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotScanned},
		{name: "a token limited to teams", env: github, repositories: repositoryList(""), api: limited, exit: ExitUsageError, wantErr: errRepositoryHidden, text: "reads only the repositories of its teams"},
		{name: "a name and a token limited to teams", flags: byName, repositories: repositoryList(""), api: limited, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "unknown and the token's access cannot be read", env: github, repositories: repositoryList(""), api: cleanTenant(http.StatusForbidden, `{}`), exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "or this token cannot read it"},
		{name: "the repository list is refused", env: github, repositories: answer(http.StatusForbidden, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck, text: "does not have the config:read permission: add config:read to the permissions of the service account"},
		{name: "the token is not accepted", env: github, repositories: answer(http.StatusUnauthorized, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck, text: "not expired"},
		{name: "the repository list fails", env: github, repositories: answer(http.StatusBadRequest, `{}`), api: unlimited, exit: ExitNetworkError, wantErr: errRepositoryCheck},
		{name: "a name and the repository list is refused", flags: byName, repositories: answer(http.StatusForbidden, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck},

		{name: "github actions, monitored without findings", env: github, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "gitlab ci, monitored without findings", env: gitlab, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "bitbucket pipelines, stored with braces", env: bitbucket, repositories: repositoryList(repo("{"+testRepositoryUUID+"}", scanned)), api: unlimited},
		{name: "azure pipelines, monitored without findings", env: azure, repositories: repositoryList(repo(testRepositoryUUID, scanned)), api: unlimited},
		{name: "a name, monitored without findings", flags: byName, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "a nullify id, monitored without findings", flags: map[string]string{"repository-id": "01HK153X00YBBXKH0A9551AJWF"}, repositories: repositoryList(repo("42", scanned)), api: unlimited, warning: "Scope: repository 42 (from --repository-id 01HK153X00YBBXKH0A9551AJWF)"},
		{name: "scanned without a selection", env: github, repositories: repositoryList(repo("42", everyRepo)), api: unlimited},
		{name: "scanned without a selection, by name", flags: byName, repositories: repositoryList(repo("42", everyRepo)), api: unlimited},
		{name: "scanned only for secrets, by name", flags: byName, repositories: repositoryList(repo("42", secretsOnly)), api: unlimited, warning: "does not scan acme/app for sast"},
		{name: "two repositories with the name, one scanned", flags: map[string]string{"repository-id": "app"}, repositories: repositoryList(repo("7", notScanned) + "," + repo("42", scanned)), api: unlimited},
		{name: "two repositories with the name, both scanned", flags: map[string]string{"repository-id": "app"}, repositories: repositoryList(repo("7", scanned) + "," + repo("42", scanned)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryAmbiguous, text: "--repository-id: 7 (acme/app), 42 (acme/app)"},
		{name: "a stored ID that no list route takes", flags: byName, repositories: repositoryList(repo("acme/app", scanned)), api: unlimited, exit: ExitUsageError, wantErr: errInvalidRepositoryID},
		{name: "a team token that sees the repository", env: github, repositories: repositoryList(repo("42", scanned)), api: limited, warning: "findings of acme/app that belong to other teams are not counted. Use a token with full access"},
		{name: "the token's access cannot be read", env: github, repositories: repositoryList(repo("42", scanned)), api: cleanTenant(http.StatusForbidden, `{}`), warning: "could not read whether the token is limited to teams"},
		{name: "an admin is never limited to teams", env: github, repositories: repositoryList(""), api: cleanTenant(http.StatusOK, `{"role":"builtin:admin","teamScopeEnabled":true}`), exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "the server did not send the scan scope", env: github, repositories: repositoryList(repo("42", `"isEnrolled":true,"timestamp":"2026-01-02T03:04:05Z"`)), api: unlimited, warning: "did not say which scans are on for acme/app"},
		{name: "every repository needs no check", flags: map[string]string{"all-repositories": "true"}, repositories: answer(http.StatusForbidden, `{}`), api: unlimited},
		{name: "scanned only for secrets", env: github, repositories: repositoryList(repo("42", secretsOnly)), api: unlimited, warning: "does not scan acme/app for sast, sca_dependencies, sca_containers"},
		{name: "no finished scan", env: github, repositories: repositoryList(repo("42", `"isEnrolled":true,"timestamp":""`)), api: unlimited, warning: "no finished scan of the default branch of acme/app"},
	}
	for command, cmd := range map[string]*cobra.Command{"gate": ciGateCmd, "report": ciReportCmd} {
		for _, tt := range tests {
			t.Run(command+"/"+tt.name, func(t *testing.T) {
				useCIEnv(t)
				for name, value := range tt.env {
					t.Setenv(name, value)
				}
				serveAPI(t, tt.repositories, tt.api)

				var out string
				var err error
				warnings := captureStderr(t, func() { out, err = runCI(t, cmd, tt.flags) })

				require.ErrorIs(t, err, tt.wantErr)
				require.Equal(t, tt.exit, ExitCodeForError(err))
				require.Equal(t, tt.exit != ExitSuccess, out == "", "a refused repository prints no result: %q", out)
				require.Contains(t, errorText(err), tt.text)
				require.Contains(t, warnings, tt.warning)
			})
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestCoverageOf(t *testing.T) {
	yes, no := true, false
	scope := func(code, secrets bool) *models.ModelsScanScopeExplanation {
		return &models.ModelsScanScopeExplanation{Code: models.ModelsScanScopeFamilyExplanation{InScope: code}, Secrets: models.ModelsScanScopeFamilyExplanation{InScope: secrets}}
	}
	tests := []struct {
		name string
		repo models.ModelsRepositoryPublic
		want repositoryCoverage
	}{
		{name: "the scan scope wins over the enrolment", repo: models.ModelsRepositoryPublic{IsEnrolled: true, SecretsEnrolled: &yes, ScanScope: scope(false, false)}, want: repositoryCoverage{confirmed: true}},
		{name: "in scope without an enrolment", repo: models.ModelsRepositoryPublic{ScanScope: scope(true, true)}, want: repositoryCoverage{code: true, secrets: true, confirmed: true}},
		{name: "enrolled", repo: models.ModelsRepositoryPublic{IsEnrolled: true, SecretsEnrolled: &no}, want: repositoryCoverage{code: true, secrets: true}},
		{name: "enrolled for secrets only", repo: models.ModelsRepositoryPublic{SecretsEnrolled: &yes}, want: repositoryCoverage{secrets: true}},
		{name: "enrolled and excluded", repo: models.ModelsRepositoryPublic{IsEnrolled: true, SecretsEnrolled: &yes, Excluded: &yes}},
		{name: "not enrolled"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, coverageOf(tt.repo))
		})
	}
}

// TestRepositoryQueries checks that the lookup finds an ID in each form that the server can store, and an archived
// repository.
func TestRepositoryQueries(t *testing.T) {
	const upper = "0F1E2D3C-AAAA-BBBB-CCCC-0123456789AB"
	lower := strings.ToLower(upper)
	tests := []struct {
		name  string
		scope repositoryScope
		want  url.Values
	}{
		{name: "a number", scope: repositoryScope{id: "42"}, want: url.Values{"ids": {"42"}, "includeArchived": {"true"}}},
		{name: "a uuid", scope: repositoryScope{id: upper}, want: url.Values{"ids": {upper, lower, "{" + upper + "}", "{" + lower + "}"}, "includeArchived": {"true"}}},
		{name: "a name", scope: repositoryScope{lookup: "acme/app"}, want: url.Values{"search": {"app"}, "includeArchived": {"true"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := map[string]url.Values{}
			c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
				got[r.URL.Path] = r.URL.Query()
				_, _ = fmt.Fprint(w, `{"repositories":[]}`)
			})

			_, _, err := tt.scope.find(t.Context(), c)

			require.ErrorIs(t, err, errRepositoryNotMonitored)
			require.Equal(t, tt.want, got["/admin/repositories"])
		})
	}
}

func TestCIGateNamesTheScannersThatDidNotRun(t *testing.T) {
	useCIEnv(t)
	serveAPI(t, repositoryList(`{"owner":"acme","repository":"app","repositoryId":"42","scanScope":{"code":{"inScope":false},"secrets":{"inScope":true}}}`), emptyFindings)

	out, err := runCI(t, ciGateCmd, map[string]string{"repository-id": "42"})

	require.NoError(t, err)
	require.Contains(t, out, "Not scanned, so not covered: sast, sca_dependencies, sca_containers")
}

// TestCICommandsForAHiddenRepositoryWithFindings gives a token whose teams do not own the repository findings of its
// teams. The report lists them, and the gate still fails, because it cannot see the rest.
func TestCICommandsForAHiddenRepositoryWithFindings(t *testing.T) {
	const own, unplaced = `{"id":"s1","repositoryId":"42","severity":"HIGH"}`, `{"id":"s1","severity":"HIGH"}`
	tests := []struct {
		name       string
		cmd        *cobra.Command
		repository string
		format     string
		finding    string
		refused    bool
		exit       int
		wantErr    error
		out        string
		warning    string
	}{
		{name: "the report lists them", cmd: ciReportCmd, repository: "42", finding: own, out: "| sast | high | 1 |", warning: "Use a token with full access"},
		{name: "the report says that it is not complete", cmd: ciReportCmd, repository: "42", finding: own, out: "**Not complete.** The report has only the findings that belong to the teams of the token"},
		{name: "a sarif report", cmd: ciReportCmd, repository: "42", format: "sarif", finding: own, out: "2.1.0", warning: "Use a token with full access"},
		{name: "a report that no scanner answers", cmd: ciReportCmd, repository: "42", finding: own, refused: true, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "the gate fails", cmd: ciGateCmd, repository: "42", finding: own, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "a report by name", cmd: ciReportCmd, repository: "acme/app", finding: own, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "a report with findings of another repository", cmd: ciReportCmd, repository: "7", finding: own, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "a report with findings that name no repository", cmd: ciReportCmd, repository: "42", finding: unplaced, exit: ExitUsageError, wantErr: errRepositoryHidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			serveAPI(t, repositoryList(""), func(r *http.Request) (int, string) {
				if r.URL.Path == "/admin/access/me" {
					return http.StatusOK, `{"teamScopeEnabled":true}`
				}
				return map[bool]int{false: http.StatusOK, true: http.StatusForbidden}[tt.refused], `{"findings":[` + tt.finding + `],"numItems":1}`
			})

			flags := map[string]string{"repository-id": tt.repository}
			if tt.format != "" {
				flags["format"] = tt.format
			}
			var out string
			var err error
			warnings := captureStderr(t, func() { out, err = runCI(t, tt.cmd, flags) })

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.exit, ExitCodeForError(err))
			require.Equal(t, tt.exit != ExitSuccess, out == "", "a refused repository prints no result: %q", out)
			require.Contains(t, out, tt.out)
			require.Contains(t, warnings, tt.warning)
		})
	}
}

func TestCIGateChecksOnlyTheScannersItReads(t *testing.T) {
	const secretsOnly = `{"owner":"acme","repository":"app","repositoryId":"42","isEnrolled":false,"timestamp":"2026-01-02T03:04:05Z",` +
		`"scanScope":{"code":{"inScope":false},"secrets":{"inScope":true}}}`
	tests := []struct {
		name         string
		findingType  string
		id           string
		repositories func(*http.Request) (int, string)
		exit         int
	}{
		{name: "secrets are scanned", findingType: "secrets", id: "42", repositories: repositoryList(secretsOnly)},
		{name: "code is not scanned", findingType: "sast", id: "42", repositories: repositoryList(secretsOnly), exit: ExitUsageError},
		{name: "cloud findings have no repository", findingType: "cspm", id: "42", repositories: answer(http.StatusForbidden, `{}`)},
		{name: "cloud findings and a name", findingType: "cspm", id: "acme/app", repositories: answer(http.StatusForbidden, `{}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			serveAPI(t, tt.repositories, emptyFindings)

			_, err := runCI(t, ciGateCmd, map[string]string{"type": tt.findingType, "repository-id": tt.id})

			require.Equal(t, tt.exit, ExitCodeForError(err))
		})
	}
}
