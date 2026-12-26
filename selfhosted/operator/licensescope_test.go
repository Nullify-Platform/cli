package operator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// repositoriesAPI serves two pages of repositories and the install status.
func repositoriesAPI(t *testing.T) Options {
	t.Helper()
	pages := map[string]string{
		"":  `{"repositories":[{"tenantId":"ten-1","repositoryId":"2","owner":"acme","repository":"mono","codePaths":{"include":["services/api"]}}],"nextToken":"2"}`,
		"2": `{"repositories":[{"tenantId":"ten-1","repositoryId":"1","owner":"acme","repository":"app"}],"nextToken":""}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer token", r.Header.Get("Authorization"))
		answers := map[string]string{
			"/api/admin/install":      `{"license":{"installId":"install-a"}}`,
			"/api/admin/repositories": pages[r.URL.Query().Get("nextToken")],
		}
		_, _ = w.Write([]byte(answers[r.URL.Path]))
	}))
	t.Cleanup(server.Close)
	return Options{API: func(context.Context, string) (string, string, error) { return server.URL + "/api", "token", nil }}
}

func TestLicenseScopeExport(t *testing.T) {
	whole := RepositoryGrant{TenantID: "ten-1", RepositoryID: "1", Name: "acme/app", WholeRepository: true}
	directories := RepositoryGrant{TenantID: "ten-1", RepositoryID: "2", Name: "acme/mono", Directories: []string{"services/api"}}
	tests := []struct {
		name         string
		repositories []string
		want         []RepositoryGrant
		wantErr      error
	}{
		{name: "every repository", want: []RepositoryGrant{whole, directories}},
		{name: "one repository", repositories: []string{"--repository", "ACME/mono"}, want: []RepositoryGrant{directories}},
		{name: "a repository that the install does not have", repositories: []string{"--repository", "acme/other"}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			opts := repositoriesAPI(t)
			opts.Distribution = &DistributionOptions{Now: func() time.Time { return testNow }}
			file := filepath.Join(t.TempDir(), "scope.json")

			_, _, err := runSelfhosted(t, opts, append([]string{"license", "scope", "export", "--host", "https://nullify.example.com/api", "--file", file}, tt.repositories...)...)

			require.ErrorIs(t, err, tt.wantErr)
			raw, _ := os.ReadFile(file)
			want := map[bool][]byte{true: mustJSON(t, RepositoryScope{Format: "nullify-repository-scope/v1", InstallID: "install-a", CreatedAt: testNow, Repositories: tt.want}), false: []byte("null")}
			require.JSONEq(t, string(want[tt.wantErr == nil]), firstNonEmpty(string(raw), "null"))
		})
	}
}

func TestLicenseInstallChecksTheRepositoriesOfTheLicence(t *testing.T) {
	tests := []struct {
		name string
		host string
		ids  []string
		want string
	}{
		{name: "the install has one of them", host: "https://nullify.example.com/api", ids: []string{"1", "9"}},
		{name: "the install has none of them", host: "https://nullify.example.com/api", ids: []string{"9"}, want: "has none of them"},
		{name: "a licence without repositories", host: "https://nullify.example.com/api"},
		{name: "no API address", ids: []string{"9"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var grants []RepositoryGrant
			for _, id := range tt.ids {
				grants = append(grants, RepositoryGrant{TenantID: "ten-1", RepositoryID: id})
			}
			_, bundle := licenseBundleFile(t, LicenseClaims{ID: "lic-2", InstallID: "install-a"}, "")
			var document map[string]any
			require.NoError(t, json.Unmarshal(bundle.License, &document))
			document["roster"] = base64.RawURLEncoding.EncodeToString(mustJSON(t, grants))
			bundle.License = mustJSON(t, document)
			var stderr bytes.Buffer
			s := &settings{opts: repositoriesAPI(t)}
			s.g.host = tt.host

			data, err := renewedLicenseData(bundle, nil, false, testNow)
			require.NoError(t, err)
			written, err := parseLicenseBundle(data[licenseSecretKey])
			require.NoError(t, err)
			s.warnUnknownRepositories(t.Context(), &kube{stderr: &stderr}, written)

			require.JSONEq(t, string(bundle.License), string(written.License), "the Secret keeps the roster")
			require.Contains(t, stderr.String(), tt.want)
			require.Equal(t, tt.want == "", stderr.Len() == 0)
		})
	}
}
