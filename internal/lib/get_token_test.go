package lib

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/stretchr/testify/require"
)

func TestGetNullifyTokenPreservesStoredCredentialErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("GITHUB_ACTIONS", "")

	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)

	// Save expired credentials without a refresh token
	err = auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
		AccessToken: "expired-token",
		ExpiresAt:   time.Now().Add(-time.Hour).Unix(),
	})
	require.NoError(t, err)

	_, err = GetNullifyToken(ctx, "acme.nullify.ai", "", "")
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrNoToken),
		"should preserve stored credential error, not return generic ErrNoToken")
	require.Contains(t, err.Error(), "stored credentials")
}

// A 401 retry is only worth making when the token source can produce a
// different token. The three fixed sources must say so with
// client.ErrTokenNotRefreshable rather than handing back the rejected value.
func TestRefreshNullifyTokenRejectsFixedSources(t *testing.T) {
	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)

	tests := []struct {
		name      string
		tokenFlag string
		setup     func(t *testing.T)
	}{
		{
			name:      "nullify token flag",
			tokenFlag: "flag-token",
		},
		{
			name: "NULLIFY_TOKEN env",
			setup: func(t *testing.T) {
				t.Setenv("NULLIFY_TOKEN", "env-token")
			},
		},
		{
			name: "stored credentials without a refresh token",
			setup: func(t *testing.T) {
				require.NoError(t, auth.SaveHostCredentials("acme.nullify.ai", auth.HostCredentials{
					AccessToken: "stored-token",
					ExpiresAt:   time.Now().Add(time.Hour).Unix(),
				}))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("NULLIFY_TOKEN", "")
			t.Setenv("GITHUB_ACTIONS", "")
			if tt.setup != nil {
				tt.setup(t)
			}

			// The same inputs still resolve a token normally: forcing a refresh
			// is what changes the outcome, not the precedence chain.
			got, err := GetNullifyToken(ctx, "acme.nullify.ai", tt.tokenFlag, "")
			require.NoError(t, err)
			require.NotEmpty(t, got)

			_, err = RefreshNullifyToken(ctx, "acme.nullify.ai", tt.tokenFlag, "")
			require.ErrorIs(t, err, client.ErrTokenNotRefreshable)
		})
	}
}

func TestGetNullifyTokenRefusesGitHubExchange(t *testing.T) {
	ctx, err := logger.ConfigureDevelopmentLogger(context.Background(), "error")
	require.NoError(t, err)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/repo")

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(srv.Close)
	oldURL := githubTokenURL
	githubTokenURL = func(string) string { return srv.URL }
	t.Cleanup(func() { githubTokenURL = oldURL })

	tests := []struct {
		host    string
		wantErr error
	}{
		{host: "nullify.ai", wantErr: errRouterGitHubExchange},
		{host: "api.nullify.ai", wantErr: errRouterGitHubExchange},
		{host: "app.nullify.ai", wantErr: errRouterGitHubExchange},
		{host: "nullify.example.com/api", wantErr: errSelfHostedGitHubExchange},
		{host: "acme.example.nullify.ai/api", wantErr: errSelfHostedGitHubExchange},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			_, err := GetNullifyToken(ctx, tt.host, "", "gh-token")
			require.ErrorIs(t, err, tt.wantErr)
			require.Zero(t, requests.Load())
		})
	}
}

// The GitHub token exchange carries the GitHub token in its body: a redirect
// is returned as an error, never followed with that body.
func TestGitHubTokenExchangeDoesNotFollowRedirects(t *testing.T) {
	var followed, exchanged atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			return
		}
		exchanged.Store(r.Method == http.MethodPost && r.URL.Path == "/auth/github_token")
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	old := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = old })

	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/repo")

	oldURL := githubTokenURL
	githubTokenURL = func(string) string { return srv.URL + "/auth/github_token" }
	t.Cleanup(func() { githubTokenURL = oldURL })

	_, err := GetNullifyToken(context.Background(), "acme.nullify.ai", "", "gh-token")
	require.Error(t, err)
	require.True(t, exchanged.Load(), "the exchange never reached the server")
	require.False(t, followed.Load(), "the exchange followed a redirect")
}

// The bare instance name resolves to the marketing site, not the API, so the
// exchange must go to the api. host whichever form the host was given in.
func TestGitHubTokenExchangeTargetsTheAPIHost(t *testing.T) {
	for _, host := range []string{"acme.nullify.ai", "api.acme.nullify.ai"} {
		t.Run(host, func(t *testing.T) {
			require.Equal(t, "https://api.acme.nullify.ai/auth/github_token", githubTokenURL(host))
		})
	}
}
