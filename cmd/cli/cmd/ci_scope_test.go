package cmd

import (
	"encoding/json"
	"testing"

	"github.com/nullify-platform/cli/internal/ci"
	"github.com/stretchr/testify/require"
)

func detected(provider ci.GitProvider, id, source string) func() (ci.RepositoryID, bool) {
	return func() (ci.RepositoryID, bool) {
		return ci.RepositoryID{Provider: provider, ID: id, Source: source}, true
	}
}

func notDetected() (ci.RepositoryID, bool) { return ci.RepositoryID{}, false }

func TestResolveRepositoryScope(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		all     bool
		detect  func() (ci.RepositoryID, bool)
		remote  string
		want    repositoryScope
		wantErr error
	}{
		{
			name:   "a numeric id is a GitHub id",
			id:     "42",
			detect: notDetected,
			want:   repositoryScope{id: "42", source: "--repository-id", providerParams: []string{"githubRepositoryId", "42"}},
		},
		{
			name:   "a uuid may be a Bitbucket or an Azure id",
			id:     " {0F1E2D3C-AAAA-BBBB-CCCC-0123456789AB} ",
			detect: notDetected,
			want: repositoryScope{
				id: "0F1E2D3C-AAAA-BBBB-CCCC-0123456789AB", source: "--repository-id",
				providerParams: []string{
					"bitbucketRepositoryId", "0F1E2D3C-AAAA-BBBB-CCCC-0123456789AB",
					"azureRepositoryId", "0F1E2D3C-AAAA-BBBB-CCCC-0123456789AB",
				},
			},
		},
		{
			name:   "the flag wins over the CI platform",
			id:     "42",
			detect: detected(ci.GitProviderGitHub, "7", "GITHUB_REPOSITORY_ID"),
			want:   repositoryScope{id: "42", source: "--repository-id", providerParams: []string{"githubRepositoryId", "42"}},
		},
		{
			name:   "github actions",
			detect: detected(ci.GitProviderGitHub, "7", "GITHUB_REPOSITORY_ID"),
			want:   repositoryScope{id: "7", source: "GITHUB_REPOSITORY_ID", providerParams: []string{"githubRepositoryId", "7"}},
		},
		{
			name:   "gitlab ci has no provider parameter",
			detect: detected(ci.GitProviderGitLab, "77", "CI_PROJECT_ID"),
			want:   repositoryScope{id: "77", source: "CI_PROJECT_ID"},
		},
		{
			name:   "bitbucket pipelines",
			detect: detected(ci.GitProviderBitbucket, "01234567-89ab-cdef-0123-456789abcdef", "BITBUCKET_REPO_UUID"),
			want:   repositoryScope{id: "01234567-89ab-cdef-0123-456789abcdef", source: "BITBUCKET_REPO_UUID", providerParams: []string{"bitbucketRepositoryId", "01234567-89ab-cdef-0123-456789abcdef"}},
		},
		{
			name:   "azure pipelines",
			detect: detected(ci.GitProviderAzure, "01234567-89ab-cdef-0123-456789abcdef", "BUILD_REPOSITORY_ID"),
			want:   repositoryScope{id: "01234567-89ab-cdef-0123-456789abcdef", source: "BUILD_REPOSITORY_ID", providerParams: []string{"azureRepositoryId", "01234567-89ab-cdef-0123-456789abcdef"}},
		},
		{
			name:   "every repository",
			all:    true,
			detect: detected(ci.GitProviderGitHub, "7", "GITHUB_REPOSITORY_ID"),
			want:   repositoryScope{all: true},
		},
		{name: "no repository", detect: notDetected, wantErr: errNoRepositoryScope},
		{name: "a blank id", id: "  ", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "a zero padded id cannot match stored findings", id: "0042", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "zero is not a repository id", id: "0", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "a numeric id too large for any provider", id: "99999999999999999999", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "a repository name is looked up", id: "acme/app", detect: notDetected, want: repositoryScope{lookup: "acme/app", source: "--repository-id"}},
		{name: "a bare name is looked up", id: "app", detect: notDetected, want: repositoryScope{lookup: "app", source: "--repository-id"}},
		{name: "a nullify id is looked up", id: "01HK153X00YBBXKH0A9551AJWF", detect: notDetected, want: repositoryScope{lookup: "01HK153X00YBBXKH0A9551AJWF", source: "--repository-id"}},
		{name: "the git remote is looked up", detect: notDetected, remote: "acme/app", want: repositoryScope{lookup: "acme/app", source: "git remote"}},
		{name: "the CI platform wins over the git remote", detect: detected(ci.GitProviderGitHub, "7", "GITHUB_REPOSITORY_ID"), remote: "acme/app", want: repositoryScope{id: "7", source: "GITHUB_REPOSITORY_ID", providerParams: []string{"githubRepositoryId", "7"}}},
		{name: "text that is neither an id nor a name", id: "acme app", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "a malformed uuid is not an id", id: "0f1e2d3c-aaaa", detect: notDetected, wantErr: errInvalidRepositoryID},
		{name: "both an id and every repository", id: "42", all: true, detect: notDetected, wantErr: errConflictingRepositoryScope},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveRepositoryScope(tt.id, tt.id != "", tt.all, tt.detect, func() string { return tt.remote })

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRepositoryScopeQueryParams(t *testing.T) {
	scope := repositoryScope{id: "42", source: "--repository-id", providerParams: []string{"githubRepositoryId", "42"}}
	tests := []struct {
		scanner string
		scope   repositoryScope
		want    []string
	}{
		{"sast", scope, []string{"githubRepositoryId", "42", "repositoryIds", "42"}},
		{"sca_dependencies", scope, []string{"githubRepositoryId", "42"}},
		{"sca_containers", scope, []string{"githubRepositoryId", "42"}},
		{"secrets", scope, []string{"githubRepositoryId", "42"}},
		{"pentest", scope, nil},
		{"bughunt", scope, nil},
		{"cspm", scope, nil},
		{"sast", repositoryScope{id: "77", source: "CI_PROJECT_ID"}, []string{"repositoryIds", "77"}},
		{"secrets", repositoryScope{id: "77", source: "CI_PROJECT_ID"}, nil},
		{"sast", repositoryScope{all: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.scanner+" "+tt.scope.id, func(t *testing.T) {
			require.Equal(t, tt.want, tt.scope.queryParams(scannerByName(t, tt.scanner)))
		})
	}
}

func TestRepositoryScopeIncludes(t *testing.T) {
	scope := repositoryScope{id: "0f1e2d3c-aaaa", source: "--repository-id"}
	tests := []struct {
		name     string
		scanner  string
		scope    repositoryScope
		finding  string
		included bool
	}{
		{"the same repository", "sca_dependencies", scope, `{"repositoryId":"0f1e2d3c-aaaa"}`, true},
		{"the same id in another case and in braces", "secrets", scope, `{"repositoryId":"{0F1E2D3C-AAAA}"}`, true},
		{"another repository", "sast", scope, `{"repositoryId":"99"}`, false},
		{"a finding without a repository id counts", "sca_containers", scope, `{"id":"c1"}`, true},
		{"a finding that cannot be read counts", "sast", scope, `not json`, true},
		{"a cloud finding is never filtered", "cspm", scope, `{"repositoryId":"99"}`, true},
		{"a pentest finding is never filtered", "pentest", scope, `{"repositoryId":"99"}`, true},
		{"every repository", "sast", repositoryScope{all: true}, `{"repositoryId":"99"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.scope.includes(scannerByName(t, tt.scanner), json.RawMessage(tt.finding))
			require.Equal(t, tt.included, got)
		})
	}
}
