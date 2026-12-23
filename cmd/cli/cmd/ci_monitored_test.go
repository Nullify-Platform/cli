package cmd

import (
	"net/http"
	"testing"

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

// cleanTenant answers the caller's access with access and every findings list with an empty page.
func cleanTenant(status int, access string) func(*http.Request) (int, string) {
	bodies := map[string]string{"/admin/access/me": access}
	statuses := map[string]int{"/admin/access/me": status}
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
		{name: "a name, unknown", flags: map[string]string{"repository-id": "acme/app"}, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "acme/app (from --repository-id)"},
		{name: "a nullify id, unknown", flags: map[string]string{"repository-id": "01HK153X00YBBXKH0A9551AJWF"}, repositories: repositoryList(""), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "a server that ignores the filter returns other repositories", env: github, repositories: repositoryList(repo("7", scanned)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotMonitored},
		{name: "known but not scanned", env: github, repositories: repositoryList(repo("42", notScanned)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotScanned, text: "acme/app"},
		{name: "not enrolled on a server without the scan scope", env: github, repositories: repositoryList(repo("42", `"isEnrolled":false`)), api: unlimited, exit: ExitUsageError, wantErr: errRepositoryNotScanned},
		{name: "a token limited to teams", env: github, repositories: repositoryList(""), api: limited, exit: ExitUsageError, wantErr: errRepositoryHidden, text: "reads only the repositories of its teams"},
		{name: "a name and a token limited to teams", flags: map[string]string{"repository-id": "acme/app"}, repositories: repositoryList(""), api: limited, exit: ExitUsageError, wantErr: errRepositoryHidden},
		{name: "unknown and the token's access cannot be read", env: github, repositories: repositoryList(""), api: cleanTenant(http.StatusForbidden, `{}`), exit: ExitUsageError, wantErr: errRepositoryNotMonitored, text: "or this token cannot read it"},
		{name: "the repository list is refused", env: github, repositories: answer(http.StatusForbidden, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck, text: "does not have the config:read permission"},
		{name: "the token is not accepted", env: github, repositories: answer(http.StatusUnauthorized, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck, text: "not expired"},
		{name: "the repository list fails", env: github, repositories: answer(http.StatusBadRequest, `{}`), api: unlimited, exit: ExitNetworkError, wantErr: errRepositoryCheck},
		{name: "a name and the repository list is refused", flags: map[string]string{"repository-id": "acme/app"}, repositories: answer(http.StatusForbidden, `{}`), api: unlimited, exit: ExitAuthError, wantErr: errRepositoryCheck},

		{name: "github actions, monitored without findings", env: github, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "gitlab ci, monitored without findings", env: gitlab, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "bitbucket pipelines, stored with braces", env: bitbucket, repositories: repositoryList(repo("{"+testRepositoryUUID+"}", scanned)), api: unlimited},
		{name: "azure pipelines, monitored without findings", env: azure, repositories: repositoryList(repo(testRepositoryUUID, scanned)), api: unlimited},
		{name: "a name, monitored without findings", flags: map[string]string{"repository-id": "acme/app"}, repositories: repositoryList(repo("42", scanned)), api: unlimited},
		{name: "scanned without a selection", env: github, repositories: repositoryList(repo("42", everyRepo)), api: unlimited},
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

func TestCIGateChecksOnlyTheScannersItReads(t *testing.T) {
	const secretsOnly = `{"owner":"acme","repository":"app","repositoryId":"42","isEnrolled":false,"timestamp":"2026-01-02T03:04:05Z",` +
		`"scanScope":{"code":{"inScope":false},"secrets":{"inScope":true}}}`
	tests := []struct {
		name         string
		findingType  string
		repositories func(*http.Request) (int, string)
		exit         int
	}{
		{name: "secrets are scanned", findingType: "secrets", repositories: repositoryList(secretsOnly)},
		{name: "code is not scanned", findingType: "sast", repositories: repositoryList(secretsOnly), exit: ExitUsageError},
		{name: "cloud findings have no repository", findingType: "cspm", repositories: answer(http.StatusForbidden, `{}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			serveAPI(t, tt.repositories, emptyFindings)

			_, err := runCI(t, ciGateCmd, map[string]string{"type": tt.findingType, "repository-id": "42"})

			require.Equal(t, tt.exit, ExitCodeForError(err))
		})
	}
}
