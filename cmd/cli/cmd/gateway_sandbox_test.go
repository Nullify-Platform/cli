package cmd

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/sandboxcli"
	"github.com/spf13/cobra"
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

func TestSyncWriterConcurrentSandboxOutput(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	out := &syncWriter{mu: &mu, w: &buf}
	errOut := &syncWriter{mu: &mu, w: &buf}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			formatSandboxEvent(out, sandboxcli.Event{Seq: uint64(n), Type: "output", Content: fmt.Sprintf("msg-%d", n)})
		}(i)
		go func(n int) {
			defer wg.Done()
			_, _ = fmt.Fprintf(errOut, "err-%d\n", n)
		}(i)
	}
	wg.Wait()
	require.NotEmpty(t, buf.String())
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

func TestMapSandboxErrorExitCodes(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "nil", err: nil, wantCode: ExitSuccess},
		{name: "401 unauthorized", err: &sandboxcli.APIError{StatusCode: http.StatusUnauthorized, Route: "/manager/sandboxes"}, wantCode: ExitAuthError},
		{name: "403 forbidden", err: &sandboxcli.APIError{StatusCode: http.StatusForbidden, Route: "/manager/sandboxes"}, wantCode: ExitAuthError},
		{name: "500 server error", err: &sandboxcli.APIError{StatusCode: http.StatusInternalServerError, Route: "/manager/sandboxes"}, wantCode: ExitNetworkError},
		{name: "503 unavailable", err: &sandboxcli.APIError{StatusCode: http.StatusServiceUnavailable, Route: "/manager/sandboxes"}, wantCode: ExitNetworkError},
		{name: "url network error", err: &url.Error{Op: "Get", URL: "https://api.acme.nullify.ai", Err: errors.New("dial tcp: connection refused")}, wantCode: ExitNetworkError},
		{name: "400 bad request", err: &sandboxcli.APIError{StatusCode: http.StatusBadRequest, Route: "/manager/sandboxes"}, wantCode: ExitUsageError},
		{name: "404 not found", err: &sandboxcli.APIError{StatusCode: http.StatusNotFound, Route: "/manager/sandboxes/x"}, wantCode: ExitFindings},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mapped := mapSandboxError(tt.err)
			require.Equal(t, tt.wantCode, ExitCodeForError(mapped))
		})
	}
}

func TestStructuredOutputFormatsAndSandboxEventSanitization(t *testing.T) {
	newCmd := func(outFlag string) (*cobra.Command, *bytes.Buffer) {
		var buf bytes.Buffer
		c := &cobra.Command{Use: "test"}
		c.Flags().StringP("output", "o", "table", "output format")
		c.SetOut(&buf)
		if outFlag != "" {
			require.NoError(t, c.Flags().Set("output", outFlag))
		}
		return c, &buf
	}

	// Non-TTY buffer auto-selects JSON when --output is not set.
	cPipe, pipeBuf := newCmd("")
	require.Equal(t, "json", resolvedOutputFormat(cPipe, false))
	require.NoError(t, printStructuredData(cPipe, "json", map[string]string{"id": "sb-1"}))
	require.Contains(t, pipeBuf.String(), `"id": "sb-1"`)

	// Explicit -o yaml renders YAML.
	cYAML, yamlBuf := newCmd("yaml")
	require.Equal(t, "yaml", resolvedOutputFormat(cYAML, false))
	require.NoError(t, printStructuredData(cYAML, "yaml", map[string]string{"id": "sb-1"}))
	require.Contains(t, yamlBuf.String(), "id: sb-1")

	// --json overrides explicit -o table.
	cJSONAlias, _ := newCmd("table")
	require.Equal(t, "table", resolvedOutputFormat(cJSONAlias, false))
	require.Equal(t, "json", resolvedOutputFormat(cJSONAlias, true))

	// formatSandboxEvent strips OSC/CSI while keeping SGR.
	var evBuf bytes.Buffer
	formatSandboxEvent(&evBuf, sandboxcli.Event{
		Seq:     7,
		Type:    "stdout",
		Content: "\x1b]0;evil\x07\x1b[32mok\x1b[0m\x1b[2J",
	})
	require.Equal(t, "[#7] [stdout] \x1b[32mok\x1b[0m\n", evBuf.String())
}
