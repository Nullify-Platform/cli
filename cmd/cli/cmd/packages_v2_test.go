package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

func TestEvaluateAndEnforcePackageRunTiers(t *testing.T) {
	cooldownReport := pkgpolicy.Report{
		DenyUnchecked: true,
		Verdicts: []pkgpolicy.Verdict{{
			Package:     pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "fresh-pkg", Version: "1.0.0"},
			Status:      pkgpolicy.StatusBlocked,
			Action:      "hide",
			Rule:        "cooldown",
			Reason:      "Published 2 hours ago.",
			Requestable: true,
		}},
	}
	malwareReport := pkgpolicy.Report{
		DenyUnchecked: true,
		Verdicts: []pkgpolicy.Verdict{{
			Package:     pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "evil-pkg", Version: "1.0.0"},
			Status:      pkgpolicy.StatusBlocked,
			Action:      "block",
			Rule:        "malware",
			Reason:      "Known malware.",
			Requestable: false,
		}},
	}

	t.Run("audit tier allows silently", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierAudit},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "npm install fresh-pkg@1.0.0", "",
		)
		require.NoError(t, err)
		require.Empty(t, errOut.String())
	})

	t.Run("warn tier prints warning and allows", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierWarn},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "npm install fresh-pkg@1.0.0", "",
		)
		require.NoError(t, err)
		require.Contains(t, errOut.String(), "Warning:")
		require.Contains(t, errOut.String(), "fresh-pkg")
	})

	t.Run("block_with_override without reason prints override and request hints", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "npm install fresh-pkg@1.0.0", "",
		)
		require.Error(t, err)
		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, errOut.String(), `nullify packages run --override-reason "<reason>" -- npm install fresh-pkg@1.0.0`)
		require.Contains(t, errOut.String(), `nullify packages request npm:fresh-pkg@1.0.0 --reason "<reason>"`)
	})

	t.Run("block_with_override with reason posts to /pkgfirewall/overrides and allows", func(t *testing.T) {
		var posted pkgpolicy.OverrideRequest
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, "/pkgfirewall/overrides", r.URL.Path)
			require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
			_ = json.NewEncoder(w).Encode(pkgpolicy.OverrideEvent{ID: "ovr_1", CreatedAt: time.Now().UTC()})
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			client, []string{"npm", "install", "fresh-pkg@1.0.0"}, "npm install fresh-pkg@1.0.0", "needed for urgent hotfix",
		)
		require.NoError(t, err)
		require.Equal(t, "fresh-pkg", posted.PackageName)
		require.Equal(t, "needed for urgent hotfix", posted.Reason)
		require.Contains(t, errOut.String(), "break-glass override recorded")
	})

	t.Run("block_with_override refuses malware even with override reason", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, malwareReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			nil, []string{"npm", "install", "evil-pkg@1.0.0"}, "npm install evil-pkg@1.0.0", "trying to bypass malware",
		)
		require.Error(t, err)
		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, err.Error(), "cannot be overridden")
	})

	t.Run("hard_block refuses even with override reason", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierHardBlock},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "npm install fresh-pkg@1.0.0", "trying to bypass hard block",
		)
		require.Error(t, err)
		require.Equal(t, ExitFindings, ExitCodeForError(err))
	})

	for _, rule := range []string{"license", "license_unknown"} {
		licenseReport := pkgpolicy.Report{
			DenyUnchecked: true,
			Verdicts: []pkgpolicy.Verdict{{
				Package:     pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "gpl-pkg", Version: "1.0.0"},
				Status:      pkgpolicy.StatusBlocked,
				Action:      "block",
				Rule:        rule,
				Reason:      "Disallowed license.",
				Requestable: true,
			}},
		}

		t.Run("allowLicenseOverride=false refuses "+rule+" even with override reason", func(t *testing.T) {
			var errOut bytes.Buffer
			err := evaluateAndEnforcePackageRun(
				t.Context(), &errOut, licenseReport,
				pkgpolicy.PolicySettings{
					EnforcementTier:        pkgpolicy.TierBlockWithOverride,
					AllowLicenseOverride:   false,
					OverrideNotifySecurity: true,
				},
				nil, []string{"npm", "install", "gpl-pkg@1.0.0"}, "npm install gpl-pkg@1.0.0", "trying to override license",
			)
			require.Error(t, err)
			require.Equal(t, ExitFindings, ExitCodeForError(err))
			require.Contains(t, err.Error(), "cannot be overridden")
		})

		t.Run("allowLicenseOverride=true permits override for "+rule, func(t *testing.T) {
			var posted pkgpolicy.OverrideRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
				_ = json.NewEncoder(w).Encode(pkgpolicy.OverrideEvent{ID: "ovr_lic", CreatedAt: time.Now().UTC()})
			}))
			defer srv.Close()

			client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
			var errOut bytes.Buffer
			err := evaluateAndEnforcePackageRun(
				t.Context(), &errOut, licenseReport,
				pkgpolicy.PolicySettings{
					EnforcementTier:        pkgpolicy.TierBlockWithOverride,
					AllowLicenseOverride:   true,
					OverrideNotifySecurity: true,
				},
				client, []string{"npm", "install", "gpl-pkg@1.0.0"}, "npm install gpl-pkg@1.0.0", "approved internal tool use",
			)
			require.NoError(t, err)
			require.Equal(t, rule, posted.Rule)
			require.Contains(t, errOut.String(), "break-glass override recorded")
		})
	}
}

func TestPackagesExplainRequestAndOverridesCommands(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/exception-requests/explain":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ecosystem":      "npm",
				"name":           "fresh-pkg",
				"packageVersion": "1.0.0",
				"action":         "hide",
				"rule":           "cooldown",
				"reason":         "Published 2 hours ago.",
				"requestable":    true,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"policyRevision": 4,
				"policy": map[string]any{
					"enforcementTier":        "block_with_override",
					"overrideNotifySecurity": true,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/pkgfirewall/exception-requests":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request": map[string]any{
					"id":        "req_abc",
					"ecosystem": "npm",
					"name":      "fresh-pkg",
					"state":     "pending",
					"url":       "https://app.nullify.ai/pkgfirewall/requests/req_abc",
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/overrides":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"overrides": []map[string]any{{
					"id":              "ovr_1",
					"userId":          "alice@acme.com",
					"deviceId":        "mac-01",
					"ecosystem":       "brew",
					"packageName":     "jq",
					"packageVersion":  "1.7.1",
					"rule":            "cooldown",
					"reason":          "CI tooling update",
					"enforcementTier": "block_with_override",
					"createdAt":       now,
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	pkg, err := pkgpolicy.ParseSpec("npm:fresh-pkg@1.0.0")
	require.NoError(t, err)

	// Explain text & JSON.
	var explainOut bytes.Buffer
	require.NoError(t, runPackagesExplain(t.Context(), &explainOut, client, pkg, false))
	require.Contains(t, explainOut.String(), "Enforcement Tier: block_with_override")
	require.Contains(t, explainOut.String(), "Overridable:      true")
	require.Contains(t, explainOut.String(), "nullify packages request npm:fresh-pkg@1.0.0")

	var explainJSON bytes.Buffer
	require.NoError(t, runPackagesExplain(t.Context(), &explainJSON, client, pkg, true))
	var parsedExplain packageExplainOutput
	require.NoError(t, json.Unmarshal(explainJSON.Bytes(), &parsedExplain))
	require.True(t, parsedExplain.Overridable)
	require.Equal(t, pkgpolicy.TierBlockWithOverride, parsedExplain.EnforcementTier)

	// Request exception.
	var reqOut bytes.Buffer
	require.NoError(t, runPackagesRequest(t.Context(), &reqOut, client, pkg, "Required for customer patch", 14, false))
	require.Contains(t, reqOut.String(), "req_abc")
	require.Contains(t, reqOut.String(), "https://app.nullify.ai/pkgfirewall/requests/req_abc")

	// List overrides.
	var ovrOut bytes.Buffer
	require.NoError(t, runPackagesOverrides(t.Context(), &ovrOut, client, 20, false))
	require.Contains(t, ovrOut.String(), "brew:jq@1.7.1")
	require.Contains(t, ovrOut.String(), "CI tooling update")
	require.Contains(t, ovrOut.String(), "alice@acme.com")
}
