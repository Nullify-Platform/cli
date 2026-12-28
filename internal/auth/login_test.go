package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newAuthServer points the package's auth calls at h and isolates the
// credential store, which SaveHostCredentials writes under os.UserHomeDir().
func newAuthServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	oldBase, oldClient := authBaseURL, httpClient
	authBaseURL = func(string) string { return srv.URL }
	httpClient = srv.Client()
	t.Cleanup(func() {
		authBaseURL, httpClient = oldBase, oldClient
		srv.Close()
	})
	t.Setenv("HOME", t.TempDir())
	return srv
}

// refreshHandler answers as POST /auth/native/refresh does.
func refreshHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"access_token":"new-id-token","refresh_token":"new-refresh","expiresIn":3600,"installationIds":[],"expiresAt":1,` +
		`"queryParameters":{"githubOwnerId":"42"}}`))
}

func TestRefreshToken(t *testing.T) {
	const host = "example.nullify.ai"
	tests := []struct {
		name        string
		status      int
		body        string
		want        string
		wantRefresh string
		wantErr     error
	}{
		{name: "the server rotates the refresh token", status: http.StatusOK, body: `{"access_token":"new","refresh_token":"rotated","expiresIn":3600}`, want: "new", wantRefresh: "rotated"},
		{name: "the server keeps the refresh token", status: http.StatusOK, body: `{"access_token":"new","refresh_token":"","expiresIn":3600}`, want: "new", wantRefresh: "stored-refresh"},
		{name: "the refresh token is refused", status: http.StatusUnauthorized, wantRefresh: "stored-refresh", wantErr: errRefreshRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			newAuthServer(t, func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.Equal(t, "POST /auth/native/refresh", r.Method+" "+r.URL.Path)
				assert.JSONEq(t, `{"refresh_token":"stored-refresh"}`, string(body))
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})

			got, err := refreshStored(t, host, "stored-refresh")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			creds, err := LoadCredentials()
			require.NoError(t, err)
			require.Equal(t, tt.want, creds[host].AccessToken)
			require.Equal(t, tt.wantRefresh, creds[host].RefreshToken)
		})
	}
}

// The refresh response carries the server's default org (the lowest id). It
// is not the user's pick, so it must not land in the store or replace the
// scope already there.
func TestRefreshTokenLeavesStoredOrgAlone(t *testing.T) {
	newAuthServer(t, refreshHandler)
	stored := HostCredentials{
		AccessToken:     "old",
		RefreshToken:    "rt",
		QueryParameters: map[string]string{"githubOwnerId": "7"},
	}
	if err := SaveHostCredentials("example.nullify.ai", stored); err != nil {
		t.Fatalf("SaveHostCredentials: %v", err)
	}

	if _, err := refreshToken(context.Background(), hostLogin{creds: stored, authHost: "example.nullify.ai", key: "example.nullify.ai"}); err != nil {
		t.Fatalf("refreshToken: %v", err)
	}

	creds, err := LoadCredentials()
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if got := creds[CredentialKey("example.nullify.ai")].QueryParameters; got["githubOwnerId"] != "7" {
		t.Errorf("saved QueryParameters = %v, want the stored githubOwnerId=7", got)
	}
}

func TestRefreshTokenNoTokenAnywhere(t *testing.T) {
	newAuthServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"expiresIn":3600}`))
	})

	_, err := refreshStored(t, "example.nullify.ai", "rt")
	if err == nil {
		t.Fatal("want an error when the answer has no token")
	}
}

func TestRefreshTokenNon200(t *testing.T) {
	newAuthServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, err := refreshStored(t, "example.nullify.ai", "rt")
	if err == nil {
		t.Fatal("want an error on a non-200 refresh")
	}
}

func TestGetValidTokenReturnsStoredTokenWhenUnexpired(t *testing.T) {
	newAuthServer(t, func(http.ResponseWriter, *http.Request) {
		t.Error("refresh must not be attempted while the token is still valid")
	})
	seed(t, "example.nullify.ai", "live-token", "rt", time.Now().Add(time.Hour).Unix())

	got, err := GetValidToken(context.Background(), "example.nullify.ai")
	if err != nil {
		t.Fatalf("GetValidToken: %v", err)
	}
	if got != "live-token" {
		t.Errorf("token = %q, want live-token", got)
	}
}

func TestGetValidTokenRefreshesWhenExpired(t *testing.T) {
	newAuthServer(t, refreshHandler)
	seed(t, "example.nullify.ai", "old-token", "rt", time.Now().Add(-time.Hour).Unix())

	got, err := GetValidToken(context.Background(), "example.nullify.ai")
	if err != nil {
		t.Fatalf("GetValidToken: %v", err)
	}
	if got != "new-id-token" {
		t.Errorf("token = %q, want the refreshed new-id-token", got)
	}
}

// ForceRefreshToken exists so a caller holding a token the server rejects can
// get a new one even though the stored expiry still looks valid.
func TestForceRefreshTokenIgnoresUnexpiredCredential(t *testing.T) {
	newAuthServer(t, refreshHandler)
	seed(t, "example.nullify.ai", "revoked-token", "rt", time.Now().Add(time.Hour).Unix())

	got, err := ForceRefreshToken(context.Background(), "example.nullify.ai")
	if err != nil {
		t.Fatalf("ForceRefreshToken: %v", err)
	}
	if got != "new-id-token" {
		t.Errorf("token = %q, want new-id-token", got)
	}
}

func TestForceRefreshTokenWithoutRefreshToken(t *testing.T) {
	newAuthServer(t, func(http.ResponseWriter, *http.Request) {
		t.Error("refresh must not be attempted without a stored refresh token")
	})
	seed(t, "example.nullify.ai", "tok", "", time.Now().Add(time.Hour).Unix())

	_, err := ForceRefreshToken(context.Background(), "example.nullify.ai")
	if !errors.Is(err, ErrNotRefreshable) {
		t.Fatalf("err = %v, want ErrNotRefreshable", err)
	}
}

func seed(t *testing.T, host, access, refresh string, expiresAt int64) {
	t.Helper()
	err := SaveHostCredentials(host, HostCredentials{
		AccessToken:  access,
		RefreshToken: refresh,
		ExpiresAt:    expiresAt,
	})
	if err != nil {
		t.Fatalf("seed credentials: %v", err)
	}
}

// refreshStored stores a login under host with refresh token rt and refreshes
// it, as a command would.
func refreshStored(t *testing.T, host, rt string) (string, error) {
	t.Helper()
	stored := HostCredentials{RefreshToken: rt}
	if err := SaveHostCredentials(host, stored); err != nil {
		t.Fatalf("SaveHostCredentials: %v", err)
	}
	return refreshToken(context.Background(), hostLogin{creds: stored, authHost: host, key: CredentialKey(host)})
}

func TestSelfHostedDiscoveryRefreshAndOrganizationScope(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/cli/config":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"auth_host":    r.Host,
				"api_base_url": "https://" + r.Host + "/api",
			})
		case "/api/auth/native/refresh":
			refreshHandler(w, r)
		case "/api/auth/tenants":
			if r.Header.Get("Authorization") != "Bearer new-id-token" {
				http.Error(w, "missing API token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"tenants":[{"id":"GitLab-42","displayName":"Fixture GitLab","current":true,"queryParameters":{"gitlabGroupId":"42"}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	oldClient := httpClient
	httpClient = server.Client()
	t.Cleanup(func() { httpClient = oldClient })

	base := strings.TrimPrefix(server.URL, "https://") + "/api"
	authHost, err := DiscoverAuthHost(t.Context(), base)
	require.NoError(t, err)
	require.Equal(t, base, authHost)

	token, err := refreshStored(t, authHost, "fixture-refresh")
	require.NoError(t, err)
	require.Equal(t, "new-id-token", token)

	list, err := ListInstallOrgs(t.Context(), base, token)
	require.NoError(t, err)
	require.Len(t, list.Orgs, 1)
	require.Equal(t, base, list.Orgs[0].DataHost())
	require.Equal(t, map[string]string{"gitlabGroupId": "42"}, list.Orgs[0].Query())
}

func TestSignInHelpMatchesLoginHost(t *testing.T) {
	cloud := signInHelp("api.nullify.ai")
	require.Contains(t, cloud, "app.nullify.ai")
	require.Contains(t, cloud, "return to this terminal")
	require.NotContains(t, cloud, "GitHubNullify")
	require.NotContains(t, cloud, "AzureEntra")
	require.Contains(t, signInHelp("api.router.dev.nullify.ai"), "https://app.router.dev.nullify.ai")
	require.Equal(t, "Sign in with your organization's identity provider for https://cluster.example.com/api.", signInHelp("cluster.example.com/api"))
	require.NotContains(t, signInHelp("api.acme.nullify.ai"), "GitHubNullify")
}
