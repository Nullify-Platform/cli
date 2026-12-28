package cmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func TestResolveCommandAuthUsesEnvTokenWithoutStoredCredentials(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	t.Setenv("NULLIFY_TOKEN", "env-token")

	originalHost := host
	originalNullifyToken := nullifyToken
	originalGithubToken := githubToken
	host = ""
	nullifyToken = ""
	githubToken = ""
	t.Cleanup(func() {
		host = originalHost
		nullifyToken = originalNullifyToken
		githubToken = originalGithubToken
	})

	authCtx, err := resolveCommandAuth(context.Background())
	require.NoError(t, err)
	require.Equal(t, "acme.nullify.ai", authCtx.AuthHost)
	require.Equal(t, "acme.nullify.ai", authCtx.DataHost)
	require.Equal(t, "env-token", authCtx.Token)
	require.Empty(t, authCtx.QueryParams)
}

// Logins before this CLI saved the server's default org (the lowest id) as
// query_parameters. That was never the user's choice, so it must not scope
// requests: an API token leaves the org to the server instead.
func TestResolveCommandAuthIgnoresLegacySavedScope(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "acme.nullify.ai")
	t.Setenv("NULLIFY_TOKEN", "env-token")
	t.Setenv("NULLIFY_ORG", "")
	t.Setenv("NULLIFY_GITHUB_OWNER_ID", "")

	err := auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
		AccessToken:  "stored-token",
		RefreshToken: "refresh-token",
		ExpiresAt:    time.Now().Add(time.Hour).Unix(),
		QueryParameters: map[string]string{
			"githubOwnerId": "123",
		},
	})
	require.NoError(t, err)
	stubOrgList(t, func(string) (auth.OrgList, error) {
		t.Error("an API token with no explicit org must not list orgs")
		return auth.OrgList{}, nil
	})

	originalHost := host
	originalNullifyToken := nullifyToken
	originalGithubToken := githubToken
	host = ""
	nullifyToken = ""
	githubToken = ""
	t.Cleanup(func() {
		host = originalHost
		nullifyToken = originalNullifyToken
		githubToken = originalGithubToken
	})

	authCtx, err := resolveCommandAuth(context.Background())
	require.NoError(t, err)
	require.Empty(t, authCtx.QueryParams)
}

func resetCommandFlags(t *testing.T) {
	t.Helper()
	originalHost := host
	originalNullifyToken := nullifyToken
	originalGithubToken := githubToken
	originalCoverTenant := coverTenant
	host = ""
	nullifyToken = ""
	githubToken = ""
	coverTenant = func(_ context.Context, tenant string) (bool, error) { return auth.CoverSelectedTenant(tenant) }
	t.Cleanup(func() {
		host = originalHost
		nullifyToken = originalNullifyToken
		githubToken = originalGithubToken
		coverTenant = originalCoverTenant
	})
}

func saveRouterCredentials(t *testing.T, dataHost string) {
	t.Helper()
	require.NoError(t, auth.SaveHostCredentials(auth.RouterHost, auth.HostCredentials{
		AccessToken:     "router-token",
		RefreshToken:    "router-refresh",
		ExpiresAt:       time.Now().Add(time.Hour).Unix(),
		DataHost:        dataHost,
		Installation:    "acme",
		QueryParameters: map[string]string{"githubOwnerId": "7"},
	}))
}

func TestResolveCommandAuthHosts(t *testing.T) {
	tests := []struct {
		name         string
		configHost   string
		envHost      string
		flagHost     string
		envToken     string
		routerCreds  bool
		routerData   string
		tenantCreds  bool
		wantAuthHost string
		wantDataHost string
		wantToken    string
		wantErr      string
		githubCI     bool
	}{
		{
			name:         "router config uses the selected installation for data",
			configHost:   "nullify.ai",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			wantAuthHost: "nullify.ai",
			wantDataHost: "acme.nullify.ai",
			wantToken:    "router-token",
		},
		{
			name:         "router alias flag",
			flagHost:     "https://app.nullify.ai",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			wantAuthHost: "nullify.ai",
			wantDataHost: "acme.nullify.ai",
			wantToken:    "router-token",
		},
		{
			name:     "dev router alias flag",
			flagHost: "app.router.dev.nullify.ai",
			wantErr:  "no organization selected",
		},
		{
			name:        "router without a selected installation fails",
			configHost:  "nullify.ai",
			routerCreds: true,
			routerData:  "",
			wantErr:     "no organization selected",
		},
		{
			name:       "router with an env token and no sign-in points CI at the instance",
			configHost: "nullify.ai",
			envToken:   "env-token",
			wantErr:    "set --host or NULLIFY_HOST to <instance>.nullify.ai",
		},
		{
			name:       "router with a GitHub Actions exchange and no sign-in points CI at the instance",
			configHost: "nullify.ai",
			githubCI:   true,
			wantErr:    "set --host or NULLIFY_HOST to <instance>.nullify.ai",
		},
		{
			name:         "tenant host the router login selected signs in through the router",
			envHost:      "acme.nullify.ai",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			wantAuthHost: "api.nullify.ai",
			wantDataHost: "acme.nullify.ai",
			wantToken:    "router-token",
		},
		{
			name:        "tenant host the router does not cover is not authenticated",
			envHost:     "beta.nullify.ai",
			routerCreds: true,
			routerData:  "acme.nullify.ai",
			wantErr:     "not authenticated for beta.nullify.ai - run 'nullify auth login --host beta.nullify.ai'",
		},
		{
			name:         "tenant env token ignores router query parameters",
			envHost:      "acme.nullify.ai",
			envToken:     "env-token",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			wantAuthHost: "acme.nullify.ai",
			wantDataHost: "acme.nullify.ai",
			wantToken:    "env-token",
		},
		{
			name:         "tenant host uses its own credentials",
			envHost:      "acme.nullify.ai",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			tenantCreds:  true,
			wantAuthHost: "acme.nullify.ai",
			wantDataHost: "acme.nullify.ai",
			wantToken:    "tenant-token",
		},
		{
			name:         "other tenant stays on its own host",
			envHost:      "beta.nullify.ai",
			envToken:     "env-token",
			routerCreds:  true,
			routerData:   "acme.nullify.ai",
			wantAuthHost: "beta.nullify.ai",
			wantDataHost: "beta.nullify.ai",
			wantToken:    "env-token",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("NULLIFY_HOST", tt.envHost)
			t.Setenv("NULLIFY_TOKEN", tt.envToken)
			t.Setenv("NULLIFY_GITHUB_OWNER_ID", "")
			t.Setenv("GITHUB_ACTIONS", "")
			t.Setenv("GITHUB_REPOSITORY", "")
			resetCommandFlags(t)
			host = tt.flagHost
			if tt.githubCI {
				t.Setenv("GITHUB_ACTIONS", "true")
				t.Setenv("GITHUB_REPOSITORY", "acme/repo")
				githubToken = "gh-token"
			}

			if tt.configHost != "" {
				require.NoError(t, auth.SaveConfig(&auth.Config{Host: tt.configHost}))
			}
			if tt.routerCreds {
				saveRouterCredentials(t, tt.routerData)
			}
			if tt.tenantCreds {
				require.NoError(t, auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
					AccessToken:     "tenant-token",
					ExpiresAt:       time.Now().Add(time.Hour).Unix(),
					QueryParameters: map[string]string{"githubOwnerId": "1"},
				}))
			}

			authCtx, err := resolveCommandToken(context.Background())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAuthHost, authCtx.AuthHost)
			require.Equal(t, tt.wantDataHost, authCtx.DataHost)
			require.Equal(t, tt.wantToken, authCtx.Token)
			require.Equal(t, "https://api."+tt.wantDataHost, authCtx.APIClient().BaseURL)
			require.Equal(t, "https://api."+tt.wantDataHost, authCtx.Client().BaseURL)

			nullifyClient, err := getNullifyClientE(context.Background())
			require.NoError(t, err)
			require.Equal(t, "https://api."+tt.wantDataHost, nullifyClient.BaseURL)
		})
	}
}

func TestDashboardURL(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tests := map[string]string{
		"nullify.ai":            "https://app.nullify.ai",
		"router.dev.nullify.ai": "https://app.router.dev.nullify.ai",
		"acme.nullify.ai":       "https://app.acme.nullify.ai",
		"api.acme.nullify.ai":   "https://app.acme.nullify.ai",
	}
	for commandHost, want := range tests {
		require.Equal(t, want, dashboardURL(commandHost), commandHost)
	}

	router, ok := auth.RouterFor("nullify.ai")
	require.True(t, ok)
	require.NoError(t, auth.BindTenant("bound.nullify.ai", router))
	require.Equal(t, "https://app.nullify.ai", dashboardURL("bound.nullify.ai"),
		"an instance bound to the router uses the router's dashboard")
}

// A router login's MCP server sends requests to the selected data host and
// gets and refreshes its token at the router, which the data host is bound to.
func TestMCPClientUsesAuthHostForTokensAndDataHostForRequests(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "nullify.ai")
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("GITHUB_ACTIONS", "")
	resetCommandFlags(t)
	require.NoError(t, auth.SaveHostCredentials(auth.RouterHost, auth.HostCredentials{
		AccessToken: "router-token",
		ExpiresAt:   time.Now().Add(time.Hour).Unix(),
		DataHost:    "acme.nullify.ai",
	}))

	apiClient, _, _, err := mcpServeConfig(context.Background(), "default")
	require.NoError(t, err)
	require.Equal(t, "https://api.acme.nullify.ai", apiClient.BaseURL)
	require.Empty(t, apiClient.DefaultParams, "no handler reads a repository query parameter")

	tokenProvider, refreshProvider := mcpTokenProviders(auth.RouterHost)
	token, err := tokenProvider(context.Background())
	require.NoError(t, err)
	require.Equal(t, "router-token", token)
	_, err = refreshProvider(context.Background())
	require.ErrorIs(t, err, client.ErrTokenNotRefreshable, "refresh must look up the router credentials")

	authHost, err := auth.AuthHostFor("acme.nullify.ai")
	require.NoError(t, err)
	require.Equal(t, "api.nullify.ai", authHost, "the selected data host is bound to the router")
	dataTokenProvider, _ := mcpTokenProviders("acme.nullify.ai")
	token, err = dataTokenProvider(context.Background())
	require.NoError(t, err)
	require.Equal(t, "router-token", token)
}

func TestFixDeadlineCancelsCredentialRefresh(t *testing.T) {
	t.Cleanup(func() { goleak.VerifyNone(t) })

	for _, tt := range []struct {
		name   string
		cancel bool
	}{
		{name: "wait deadline"},
		{name: "caller cancellation", cancel: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			loginEnv(t)
			parent, cancel := context.WithTimeout(context.Background(),
				2*time.Second)
			defer cancel()
			var refreshes atomic.Int32
			refreshCanceled := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(
				w http.ResponseWriter, r *http.Request,
			) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/fix"):
					fmt.Fprint(w, `{"autoFixState":"in_progress_requested","runId":"r1"}`)
				case strings.HasSuffix(r.URL.Path, "/status"):
					w.WriteHeader(http.StatusUnauthorized)
				case r.URL.Path == "/auth/native/refresh":
					_, _ = io.Copy(io.Discard, r.Body)
					refreshes.Add(1)
					if tt.cancel {
						cancel()
					}
					<-r.Context().Done()
					close(refreshCanceled)
				}
			}))
			t.Cleanup(server.Close)
			target, err := url.Parse(server.URL)
			require.NoError(t, err)
			previous := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(
				r *http.Request,
			) (*http.Response, error) {
				forwarded := r.Clone(r.Context())
				forwarded.URL.Scheme = target.Scheme
				forwarded.URL.Host = target.Host
				return previous.RoundTrip(forwarded)
			})
			t.Cleanup(func() { http.DefaultTransport = previous })
			ctx, err := logger.ConfigureDevelopmentLogger(parent, "error")
			require.NoError(t, err)
			authCtx, err := resolveCommandToken(ctx)
			require.NoError(t, err)
			c, err := newRefreshingAPIClient(ctx, authCtx, nil)
			require.NoError(t, err)

			started := time.Now()
			got, err := findings.Fix(ctx, c, "sast", "f1",
				findings.FixOptions{Timeout: 100 * time.Millisecond})

			require.Less(t, time.Since(started), time.Second)
			if tt.cancel {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
				require.ErrorIs(t, got.Failure,
					findings.ErrAutofixStatusUnreadable)
			}
			require.Equal(t, int32(1), refreshes.Load())
			require.Equal(t, "r1", got.RunID)
			select {
			case <-refreshCanceled:
			case <-time.After(time.Second):
				t.Fatal("credential refresh did not receive cancellation")
			}
		})
	}
}

// An API token with no host names the setting it needs, not a login.
func TestAPITokenWithoutHostNamesNullifyHost(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	resetCommandFlags(t)
	t.Setenv("NULLIFY_HOST", "")
	t.Setenv("NULLIFY_TOKEN", "machine-token")

	_, err := resolveCommandHosts(context.Background())

	require.ErrorIs(t, err, errNoHost)
	require.ErrorContains(t, err, "NULLIFY_HOST")
}
