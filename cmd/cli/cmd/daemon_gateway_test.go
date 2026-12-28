package cmd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentlink"
)

func TestDaemonGatewayUpstreamFallsBackToEnrolledHostStore(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_TOKEN", "")
	t.Setenv("NULLIFY_HOST", "")
	t.Setenv("GITHUB_TOKEN", "")
	origNullifyToken := nullifyToken
	origGithubToken := githubToken
	origHost := host
	nullifyToken = ""
	githubToken = ""
	host = ""
	t.Cleanup(func() {
		nullifyToken = origNullifyToken
		githubToken = origGithubToken
		host = origHost
	})

	token := "header." + base64.RawURLEncoding.EncodeToString([]byte(`{"tenant_id":"GitHub-42","session_id":"sess-remote-99"}`)) + ".signature"
	exp := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	var gotAuth, gotSessionID string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/manager/agent-hosts/gateway-token", r.URL.Path)
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			SessionID string `json:"sessionId"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		gotSessionID = body.SessionID
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":     token,
			"expiresAt": exp.Format(time.RFC3339),
		})
	}))
	t.Cleanup(srv.Close)

	origTransport := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	srvHost := strings.TrimPrefix(srv.URL, "https://")
	store := agentlink.Store{Dir: t.TempDir()}
	require.NoError(t, store.Save(agentlink.Enrolment{
		Instance:  srvHost,
		HostID:    "host-srv-01",
		Kind:      agentlink.KindServer,
		Token:     "enrolled-host-secret",
		IssuedAt:  time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}))

	up := daemonGatewayUpstream(context.Background(), store)
	require.NotNil(t, up)
	require.Nil(t, up.Token)
	require.True(t, up.HasHostAuth())
	require.NotNil(t, up.MintSessionToken)

	tok, err := up.MintSessionToken(context.Background(), srvHost, "sess-remote-99")
	require.NoError(t, err)
	require.Equal(t, "Bearer enrolled-host-secret", gotAuth)
	require.Equal(t, "sess-remote-99", gotSessionID)
	require.Equal(t, token, tok.Token)
	require.Equal(t, "GitHub-42", tok.TenantID)
	require.Equal(t, exp, tok.ExpiresAt)
	require.Equal(t, srv.URL, tok.BaseURL)
	enrolment, err := store.Load(srvHost)
	require.NoError(t, err)
	enrolment.TenantID = "GitHub-43"
	require.NoError(t, store.Save(enrolment))
	_, err = up.MintSessionToken(t.Context(), srvHost, "sess-remote-99")
	require.ErrorContains(t, err, "tenant does not match")
	_, err = up.MintSessionToken(t.Context(), "", "sess-remote-99")
	require.Error(t, err)
}
