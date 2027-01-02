package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/stretchr/testify/require"
)

func TestGitPolicyEventsAndRequestsCommands(t *testing.T) {
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "1")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/git-firewall/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"revision": 7,
				"policy": map[string]any{
					"version":                1,
					"kind":                   "git-firewall-policy",
					"owners":                 "github.com/acme",
					"domains":                "acme.com",
					"destination":            "block",
					"signatures":             "off",
					"author":                 "warn",
					"committer":              "off",
					"protectedRefs":          "block_with_override",
					"secrets":                "block",
					"codeVulns":              "warn",
					"dependencies":           "audit",
					"packages":               "off",
					"integrity":              "off",
					"automation":             "audit",
					"incomplete":             "off",
					"vulnMinSeverity":        "high",
					"protectedRefPatterns":   []string{"release/*"},
					"overrideNotifySecurity": true,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/git-firewall/events":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"events": []map[string]any{{
					"id":             "evt_1",
					"createdAt":      "2026-12-20T01:00:00Z",
					"action":         "override",
					"rule":           "protectedRefs",
					"repository":     "github.com/acme/api",
					"command":        "push",
					"userEmail":      "dev@acme.com",
					"overrideReason": "hotfix release INC-99",
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/admin/git-firewall/requests":
			id := r.URL.Query().Get("requestId")
			req := map[string]any{
				"id":          "req_git_1",
				"status":      "pending",
				"repository":  "github.com/acme/api",
				"rules":       []string{"protectedRefs"},
				"requestedBy": "dev@acme.com",
				"expiresAt":   "2026-12-21T00:00:00Z",
				"reason":      "urgent hotfix",
			}
			if id != "" && id != "req_git_1" {
				_ = json.NewEncoder(w).Encode(map[string]any{"requests": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"requests": []any{req}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}

	var polText, polJSON bytes.Buffer
	require.NoError(t, runGitPolicy(t.Context(), &polText, client, false))
	require.Contains(t, polText.String(), "Policy Revision:        7")
	require.Contains(t, polText.String(), "github.com/acme")
	require.Contains(t, polText.String(), "codeVulns")
	require.Contains(t, polText.String(), "block_with_override")

	require.NoError(t, runGitPolicy(t.Context(), &polJSON, client, true))
	var parsedPol gitPolicyView
	require.NoError(t, json.Unmarshal(polJSON.Bytes(), &parsedPol))
	require.Equal(t, int64(7), parsedPol.Revision)
	require.Equal(t, "warn", parsedPol.Rules["codeVulns"])

	var evText, evJSON bytes.Buffer
	require.NoError(t, runGitEvents(t.Context(), &evText, client, 20, "", false))
	require.Contains(t, evText.String(), "protectedRefs")
	require.Contains(t, evText.String(), "hotfix release INC-99")
	require.Contains(t, evText.String(), "dev@acme.com")

	require.NoError(t, runGitEvents(t.Context(), &evJSON, client, 20, "override", true))
	require.Contains(t, evJSON.String(), `"evt_1"`)

	var reqText, reqJSON bytes.Buffer
	require.NoError(t, runGitRequests(t.Context(), &reqText, client, "", false))
	require.Contains(t, reqText.String(), "req_git_1")
	require.Contains(t, reqText.String(), "urgent hotfix")

	require.NoError(t, runGitRequests(t.Context(), &reqJSON, client, "req_git_1", true))
	require.Contains(t, reqJSON.String(), `"req_git_1"`)
}

func TestWritePushHooksStripsExistingNullifyBlockInPersonalMode(t *testing.T) {
	origDir := t.TempDir()
	hookDir := t.TempDir()

	existing := "#!/bin/sh\n" + prePushHook.block() + "echo custom-user-hook\n"
	require.NoError(t, os.WriteFile(filepath.Join(origDir, "pre-push"), []byte(existing), 0o700))

	require.NoError(t, writePushHooksWithOverride(hookDir, origDir, "/usr/local/bin/nullify", gitfirewall.Approval{}, "", false))
	written, err := os.ReadFile(filepath.Join(hookDir, "pre-push"))
	require.NoError(t, err)
	text := string(written)
	require.Contains(t, text, "check-push --launcher")
	require.Contains(t, text, "echo custom-user-hook")
	require.NotContains(t, text, "check-push --hook")
	require.NotContains(t, text, prePushHook.begin())
}
