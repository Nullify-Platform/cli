package cmd

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/client"
	"github.com/stretchr/testify/require"
)

func TestMergeGatewayExecEnvStripsAllNullifyVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"NULLIFY_TOKEN=secret",
		"NULLIFY_API_KEY=secret2",
		"nullify_refresh_token=secret3",
		"Nullify_Org=acme",
		"ANTHROPIC_BASE_URL=https://old.example",
		"HOME=/home/dev",
	}
	overrides := map[string]string{
		"ANTHROPIC_BASE_URL": "http://127.0.0.1:4321",
		"ANTHROPIC_API_KEY":  "ephemeral",
		"UNSET_ME":           "",
	}

	got := mergeGatewayExecEnv(base, overrides)
	values := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		require.True(t, ok)
		values[k] = v
	}

	require.NotContains(t, values, "NULLIFY_TOKEN")
	require.NotContains(t, values, "NULLIFY_API_KEY")
	require.NotContains(t, values, "nullify_refresh_token")
	require.NotContains(t, values, "Nullify_Org")
	require.NotContains(t, values, "UNSET_ME")
	require.Equal(t, "http://127.0.0.1:4321", values["ANTHROPIC_BASE_URL"])
	require.Equal(t, "ephemeral", values["ANTHROPIC_API_KEY"])
	require.Equal(t, "/usr/bin", values["PATH"])
	require.Equal(t, "/home/dev", values["HOME"])
}

func TestTokenManagerForAuthPrefersAuthHost(t *testing.T) {
	var authHits, dataHits atomic.Int32
	authSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHits.Add(1)
		require.Equal(t, "/auth/ai-gateway/token", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "gw-jwt-live",
			"expiresAt":  time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339),
			"gatewayUrl": "https://api.router.dev.nullify.ai/ai/v1",
			"userId":     "GitHub-1",
			"tenantId":   "GitHub-42",
		})
	}))
	t.Cleanup(authSrv.Close)

	dataSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		dataHits.Add(1)
		http.Error(w, "data host should not receive /auth/ai-gateway/token", http.StatusForbidden)
	}))
	t.Cleanup(dataSrv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caBytes := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authSrv.Certificate().Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dataSrv.Certificate().Raw})...,
	)
	require.NoError(t, os.WriteFile(caFile, caBytes, 0o600))
	require.NoError(t, client.TrustCABundle(caFile))
	t.Setenv("NULLIFY_TOKEN", "test-cognito-token")

	mgr, err := tokenManagerForAuth(t.Context(), &commandAuthContext{
		AuthHost: strings.TrimPrefix(authSrv.URL, "https://") + "/",
		DataHost: strings.TrimPrefix(dataSrv.URL, "https://") + "/",
	}, map[string]string{"githubOwnerId": "42"})
	require.NoError(t, err)

	tok, err := mgr.Token(t.Context())
	require.NoError(t, err)
	require.Equal(t, "gw-jwt-live", tok.Token)
	require.Equal(t, int32(1), authHits.Load())
	require.Equal(t, int32(0), dataHits.Load())
}
