package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/stretchr/testify/require"
)

func overrideReceipt(id string, posted pkgpolicy.OverrideRequest) pkgpolicy.OverrideRecord {
	return pkgpolicy.OverrideRecord{
		ID: id, Ecosystem: posted.Ecosystem, Name: posted.Name, Version: posted.Version,
		Rule: posted.Rule, EnforcementTier: string(pkgpolicy.TierBlockWithOverride), CreatedAt: time.Now().UTC(),
	}
}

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
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "",
		)
		require.NoError(t, err)
		require.Empty(t, errOut.String())
	})

	t.Run("warn tier prints warning and allows", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierWarn},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "",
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
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "",
		)
		require.Error(t, err)
		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.Contains(t, errOut.String(), `nullify packages run --override-reason "<reason>" -- npm install fresh-pkg@1.0.0`)
		require.Contains(t, errOut.String(), `nullify packages request npm:fresh-pkg@1.0.0 --reason "<reason>"`)
	})

	t.Run("omit custom arguments from override hint", func(t *testing.T) {
		var out bytes.Buffer
		err := evaluateAndEnforcePackageRun(t.Context(), &out, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride},
			nil, []string{"npm", "install", "fresh-pkg@1.0.0", "--token=private-fixture"}, "")
		require.Error(t, err)
		require.Contains(t, out.String(), "--override-reason")
		require.NotContains(t, out.String(), "private-fixture")
	})

	t.Run("block_with_override with reason posts to /pkgfirewall/overrides and allows", func(t *testing.T) {
		var posted pkgpolicy.OverrideRequest
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, "/pkgfirewall/overrides", r.URL.Path)
			require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
			_ = json.NewEncoder(w).Encode(map[string]any{"override": overrideReceipt("ovr_1", posted)})
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			client, []string{"npm", "install", "fresh-pkg@1.0.0", "--token=private-fixture"}, "needed for urgent hotfix",
		)
		require.NoError(t, err)
		require.Equal(t, "fresh-pkg", posted.Name)
		require.Equal(t, "1.0.0", posted.Version)
		require.Equal(t, "needed for urgent hotfix", posted.Reason)
		require.Equal(t, "npm", posted.Command)
		require.Contains(t, errOut.String(), "break-glass override recorded")
		require.Contains(t, errOut.String(), "Security notifications are enabled")
	})

	for _, body := range []string{
		"", "{}", `{"override":{}}`,
		`{"override":{"id":"other","ecosystem":"npm","name":"other","version":"1.0.0","rule":"cooldown","enforcementTier":"block_with_override"}}`,
	} {
		t.Run("refuse unconfirmed override", func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
			var out bytes.Buffer
			err := evaluateAndEnforcePackageRun(t.Context(), &out, cooldownReport,
				pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride},
				client, []string{"npm", "install", "fresh-pkg@1.0.0"}, "needed for urgent hotfix")
			require.ErrorIs(t, err, pkgpolicy.ErrOverride)
			require.NotContains(t, out.String(), "override recorded")
		})
	}

	t.Run("block_with_override fails closed when override POST fails even if OverrideNotifySecurity=false", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: false},
			client, []string{"npm", "install", "fresh-pkg@1.0.0", "--token=private-fixture"}, "needed for urgent hotfix",
		)
		require.Error(t, err)
		require.Equal(t, ExitFindings, ExitCodeForError(err))
		require.NotContains(t, errOut.String(), "Security notifications are enabled")
	})

	t.Run("block_with_override without notify does not print security team notified", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var posted pkgpolicy.OverrideRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
			_ = json.NewEncoder(w).Encode(map[string]any{"override": overrideReceipt("ovr_2", posted)})
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: false},
			client, []string{"npm", "install", "fresh-pkg@1.0.0", "--token=private-fixture"}, "needed for urgent hotfix",
		)
		require.NoError(t, err)
		require.Contains(t, errOut.String(), "break-glass override recorded")
		require.NotContains(t, errOut.String(), "Security notifications are enabled")
	})

	t.Run("interactive TTY prompt overrides block_with_override", func(t *testing.T) {
		var posted pkgpolicy.OverrideRequest
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
			_ = json.NewEncoder(w).Encode(map[string]any{"override": overrideReceipt("ovr_tty", posted)})
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		var errOut bytes.Buffer
		in := strings.NewReader("y\ninteractive hotfix reason\n")
		err := evaluateAndEnforcePackageRunWithInput(
			t.Context(), in, &errOut, true, cooldownReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			client, []string{"npm", "install", "fresh-pkg@1.0.0"}, "",
		)
		require.NoError(t, err)
		require.Equal(t, "interactive hotfix reason", posted.Reason)
		require.Contains(t, errOut.String(), "Override this block? [y/N]")
	})

	t.Run("block_with_override refuses malware even with override reason", func(t *testing.T) {
		var errOut bytes.Buffer
		err := evaluateAndEnforcePackageRun(
			t.Context(), &errOut, malwareReport,
			pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride, OverrideNotifySecurity: true},
			nil, []string{"npm", "install", "evil-pkg@1.0.0"}, "trying to bypass malware",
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
			nil, []string{"npm", "install", "fresh-pkg@1.0.0"}, "trying to bypass hard block",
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
				nil, []string{"npm", "install", "gpl-pkg@1.0.0"}, "trying to override license",
			)
			require.Error(t, err)
			require.Equal(t, ExitFindings, ExitCodeForError(err))
			require.Contains(t, err.Error(), "cannot be overridden")
		})

		t.Run("allowLicenseOverride=true permits override for "+rule, func(t *testing.T) {
			var posted pkgpolicy.OverrideRequest
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.NoError(t, json.NewDecoder(r.Body).Decode(&posted))
				_ = json.NewEncoder(w).Encode(map[string]any{"override": overrideReceipt("ovr_lic", posted)})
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
				client, []string{"npm", "install", "gpl-pkg@1.0.0"}, "approved internal tool use",
			)
			require.NoError(t, err)
			require.Equal(t, rule, posted.Rule)
			require.Contains(t, errOut.String(), "break-glass override recorded")
		})
	}
}

func TestPackagesRequestShowsImmediateDecision(t *testing.T) {
	const note = "Use a patched version.\n\tCheck policy before installing."
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"request": map[string]string{
			"id": "req_1", "state": "denied", "decisionNote": note, "url": "https://example.org/requests/req_1",
		}})
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	pkg, err := pkgpolicy.ParseSpec("npm:example@1.0.0")
	require.NoError(t, err)
	var out bytes.Buffer
	require.NoError(t, runPackagesRequest(t.Context(), &out, client, pkg, "Required for testing", 0, false))
	require.Contains(t, out.String(), "req_1 (denied)")
	require.Contains(t, out.String(), "Decision note: Use a patched version. Check policy before installing.\nReview URL: https://example.org/requests/req_1")

	out.Reset()
	require.NoError(t, runPackagesRequest(t.Context(), &out, client, pkg, "Required for testing", 0, true))
	var result struct {
		Request struct {
			DecisionNote string `json:"decisionNote"`
		} `json:"request"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Equal(t, note, result.Request.DecisionNote)
}

func TestPackagesExplainRequestAndOverridesCommands(t *testing.T) {
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "1")
	now := time.Now().UTC().Truncate(time.Second)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/exception-requests/explain":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ecosystem":      "npm",
				"name":           "fresh-pkg",
				"packageVersion": "1.0.0",
				"action":         "hide",
				"rule":           "cooldown",
				"reason":         "Published 2 hours ago. Cooldown ends at 2027-01-03 15:00:00 UTC.",
				"retryAfter":     "2027-01-03T15:00:00Z",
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
					"name":            "jq",
					"version":         "1.7.1",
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
	require.Equal(t, 1, strings.Count(explainOut.String(), "2027-01-03"))
	require.Equal(t, 1, strings.Count(explainOut.String(), "Published 2 hours ago"))
	require.NotContains(t, explainOut.String(), "allowed after")
	require.Contains(t, explainOut.String(), "nullify packages request npm:fresh-pkg@1.0.0")

	var explainJSON bytes.Buffer
	require.NoError(t, runPackagesExplain(t.Context(), &explainJSON, client, pkg, true))
	var parsedExplain packageExplainOutput
	require.NoError(t, json.Unmarshal(explainJSON.Bytes(), &parsedExplain))
	require.True(t, parsedExplain.Overridable)
	require.NotNil(t, parsedExplain.RetryAfter)
	require.Contains(t, parsedExplain.RiskFacts, "Cooldown expires at 2027-01-03T15:00:00Z")
	require.Equal(t, pkgpolicy.TierBlockWithOverride, parsedExplain.EnforcementTier)

	// Request exception.
	var reqOut bytes.Buffer
	require.NoError(t, runPackagesRequest(t.Context(), &reqOut, client, pkg, "Required for customer patch", 14, false))
	require.Contains(t, reqOut.String(), "req_abc")
	require.NotContains(t, reqOut.String(), "Decision note:")
	require.Contains(t, reqOut.String(), "https://app.nullify.ai/pkgfirewall/requests/req_abc")

	// List overrides.
	var ovrOut bytes.Buffer
	require.NoError(t, runPackagesOverrides(t.Context(), &ovrOut, client, 20, false))
	require.Contains(t, ovrOut.String(), "brew:jq@1.7.1")
	require.Contains(t, ovrOut.String(), "CI tooling update")
	require.Contains(t, ovrOut.String(), "alice@acme.com")
}

func TestPackagesHookRespectsEnforcementTier(t *testing.T) {
	rep := pkgpolicy.Report{
		Verdicts: []pkgpolicy.Verdict{{
			Package:     pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "fresh-pkg", Version: "1.0.0"},
			Status:      pkgpolicy.StatusBlocked,
			Action:      "hide",
			Rule:        "cooldown",
			Reason:      "Published 2 hours ago.",
			Requestable: true,
		}},
	}

	gate, text := hookGateForReport(rep, pkgpolicy.UnavailableWarn, pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierAudit})
	require.Equal(t, pkgpolicy.GateAllow, gate)
	require.Empty(t, text)

	gate, text = hookGateForReport(rep, pkgpolicy.UnavailableWarn, pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierWarn})
	require.Equal(t, pkgpolicy.GateWarn, gate)
	require.Contains(t, text, "fresh-pkg")

	gate, text = hookGateForReport(rep, pkgpolicy.UnavailableWarn, pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierBlockWithOverride})
	require.Equal(t, pkgpolicy.GateDeny, gate)
	require.Contains(t, text, "--override-reason")

	gate, text = hookGateForReport(rep, pkgpolicy.UnavailableWarn, pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierHardBlock})
	require.Equal(t, pkgpolicy.GateDeny, gate)
	require.NotContains(t, text, "--override-reason")
}

func TestPackagesPolicyExceptionsAndRequestsAdminCommands(t *testing.T) {
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "1")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"policyRevision": 11,
				"gatewayHost":    "gw.acme.nullify.ai",
				"policy": map[string]any{
					"enforcementTier":        "block_with_override",
					"allowLicenseOverride":   true,
					"overrideNotifySecurity": true,
					"vulnBlockSeverity":      "high",
					"ecosystems": map[string]any{
						"npm":  map[string]any{"enabled": true, "enforcementTier": "hard_block"},
						"pypi": map[string]any{"enabled": true, "enforcementTier": "warn"},
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/exceptions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"exceptions": []map[string]any{{
					"id":          "exc_1",
					"state":       "active",
					"kind":        "allow",
					"ecosystem":   "npm",
					"name":        "lodash",
					"versionSpec": "4.17.21",
					"scopeKind":   "tenant",
					"expiresAt":   "2027-01-01T00:00:00Z",
					"reason":      "Approved core dependency",
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/exception-requests":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pendingTotal": 1,
				"requests": []map[string]any{{
					"id":            "req_9",
					"state":         "pending",
					"ecosystem":     "pypi",
					"name":          "requests",
					"versionSpec":   "2.32.3",
					"rule":          "cooldown",
					"requester":     "dev@acme.com",
					"requestedDays": 14,
					"reason":        "Needed for API client",
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/pkgfirewall/exception-requests/req_9/approve":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request": map[string]any{
					"id":          "req_9",
					"state":       "approved",
					"ecosystem":   "pypi",
					"name":        "requests",
					"exceptionId": "exc_99",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/pkgfirewall/exception-requests/req_9/deny":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"request": map[string]any{
					"id":        "req_9",
					"state":     "denied",
					"ecosystem": "pypi",
					"name":      "requests",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}

	var polOut bytes.Buffer
	require.NoError(t, runPackagesPolicy(t.Context(), &polOut, client, false))
	require.Contains(t, polOut.String(), "Enforcement Tier:       block_with_override")
	require.Contains(t, polOut.String(), "npm")
	require.Contains(t, polOut.String(), "pypi")

	var excOut bytes.Buffer
	require.NoError(t, runPackagesExceptions(t.Context(), &excOut, client, "active", 20, false))
	require.Contains(t, excOut.String(), "exc_1")
	require.Contains(t, excOut.String(), "npm:lodash@4.17.21")

	var reqListOut bytes.Buffer
	require.NoError(t, runPackagesRequestsList(t.Context(), &reqListOut, client, "pending", 20, false))
	require.Contains(t, reqListOut.String(), "req_9")
	require.Contains(t, reqListOut.String(), "pypi:requests@2.32.3")

	var approveOut bytes.Buffer
	require.NoError(t, runPackagesRequestApprove(t.Context(), &approveOut, client, "req_9", 14, "ok", "", "", nil, false))
	require.Contains(t, approveOut.String(), "Approved package exception request req_9")
	require.Contains(t, approveOut.String(), "exc_99")

	var denyOut bytes.Buffer
	require.NoError(t, runPackagesRequestDeny(t.Context(), &denyOut, client, "req_9", "nope", false))
	require.Contains(t, denyOut.String(), "Denied package exception request req_9")
}

func TestPythonAndRubyShimFastPath(t *testing.T) {
	require.False(t, isPythonPackageManagerArgs([]string{"script.py"}))
	require.False(t, isPythonPackageManagerArgs([]string{"-c", "print(1)"}))
	require.False(t, isPythonPackageManagerArgs([]string{"--version"}))
	require.False(t, isPythonPackageManagerArgs([]string{"-m", "http.server"}))
	require.True(t, isPythonPackageManagerArgs([]string{"-m", "pip", "install", "requests"}))
	require.True(t, isPythonPackageManagerArgs([]string{"-u", "-m", "pip", "--quiet", "install", "requests"}))
	require.True(t, isPythonPackageManagerArgs([]string{"-B", "-m", "uv", "pip", "install", "requests"}))

	require.False(t, isRubyPackageManagerArgs([]string{"app.rb"}))
	require.False(t, isRubyPackageManagerArgs([]string{"-e", "puts 1"}))
	require.True(t, isRubyPackageManagerArgs([]string{"-S", "gem", "install", "rack"}))
	require.True(t, isRubyPackageManagerArgs([]string{"-S", "bundle", "install"}))
}

func TestDeveloperLicenseOverrideWithoutAdminPolicy(t *testing.T) {
	for _, allowed := range []bool{true, false} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/pkgfirewall/exception-requests/explain" {
				t.Errorf("unexpected admin request %s", r.URL.Path)
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ecosystem": "npm", "name": "example", "packageVersion": "1.0.0",
				"action": "block", "rule": "license", "enforcementTier": "block_with_override",
				"overridable": allowed,
			})
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
		pkg := pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "example", Version: "1.0.0"}
		var out bytes.Buffer
		require.NoError(t, runPackagesExplain(t.Context(), &out, client, pkg, true))
		var result packageExplainOutput
		require.NoError(t, json.Unmarshal(out.Bytes(), &result))
		require.Equal(t, allowed, result.Overridable)

		v := pkgpolicy.VerdictFromDecision(pkg, pkgpolicy.Decision{
			Action: "block", Rule: "license", EnforcementTier: pkgpolicy.TierBlockWithOverride, Overridable: allowed,
		})
		report := pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{v}}
		require.Equal(t, allowed, report.EvaluateTier("", !allowed).Overridable)
	}
}

func TestPackagesExplainCooldownUnknownMatchesCheck(t *testing.T) {
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "1")
	var policyCalls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pkgfirewall/exception-requests/explain":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ecosystem":       "npm",
				"name":            "mystery-pkg",
				"packageVersion":  "1.0.0",
				"action":          "allow",
				"rule":            "cooldown_unknown",
				"reason":          "Release timestamp unavailable.",
				"enforcementTier": "block_with_override",
				"requestable":     false,
			})
		case "/pkgfirewall/policy":
			policyCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"policyRevision": 3,
				"policy": map[string]any{
					"enforcementTier":        "block_with_override",
					"overrideNotifySecurity": true,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	pkg, err := pkgpolicy.ParseSpec("npm:mystery-pkg@1.0.0")
	require.NoError(t, err)

	var jsonOut bytes.Buffer
	require.NoError(t, runPackagesExplain(t.Context(), &jsonOut, client, pkg, true))
	var parsed packageExplainOutput
	require.NoError(t, json.Unmarshal(jsonOut.Bytes(), &parsed))
	require.Equal(t, string(pkgpolicy.RulingUnknown), parsed.Verdict)
	require.False(t, parsed.Overridable)
	for _, fact := range parsed.RiskFacts {
		require.NotContains(t, fact, "Hard security rule: break-glass override is disabled")
	}

	// packages policy must make a single GET /pkgfirewall/policy request and never print v1 Policy Mode.
	policyCalls = 0
	var polText bytes.Buffer
	require.NoError(t, runPackagesPolicy(t.Context(), &polText, client, false))
	require.Equal(t, 1, policyCalls)
	require.NotContains(t, polText.String(), "Policy Mode:")
}

func TestLauncherStopsOnlyOnADecision(t *testing.T) {
	const name = "npm example 1.0.0"
	pkg := pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "example", Version: "1.0.0"}
	noPolicy := pkgpolicy.PackagePolicyProblem(pkgpolicy.ErrNoPolicy) + "\n"
	for _, tc := range []struct {
		name     string
		verdict  pkgpolicy.Verdict
		strict   bool
		note     bool
		wantExit int
		want     string
	}{
		{name: "allowed", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusAllowed, Reason: "No rule blocks it."}},
		{name: "no policy", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusNoPolicy}, note: true, want: noPolicy},
		{name: "service unavailable", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusUnchecked, Problem: "Nullify is unreachable"},
			want: "Nullify did not check " + name + ": Nullify is unreachable. The command continues.\n"},
		{name: "git source", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusUnverified, Problem: "not from the public registry"},
			want: "Nullify did not check " + name + ": not from the public registry. The command continues.\n"},
		{name: "ecosystem without a policy", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusNotCovered},
			want: "Nullify did not check " + name + ": your package policy does not cover it. The command continues.\n"},
		{name: "allowed with an unknown release time", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusUnchecked, Action: "allow", Rule: "cooldown_unknown", Problem: "release time unavailable"}},
		{name: "strict device, no policy", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusNoPolicy}, strict: true, wantExit: ExitFindings,
			want: name + ": not checked, no package policy for this organisation\n"},
		{name: "strict device, service unavailable", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusUnchecked, Problem: "Nullify is unreachable"}, strict: true, wantExit: ExitFindings,
			want: name + ": could not check, Nullify is unreachable\n"},
		{name: "strict device, git source", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusUnverified, Problem: "not from the public registry"}, strict: true, wantExit: ExitFindings,
			want: name + ": cannot be verified, not from the public registry\n"},
		{name: "strict device, ecosystem without a policy", verdict: pkgpolicy.Verdict{Status: pkgpolicy.StatusNotCovered}, strict: true, wantExit: ExitFindings,
			want: name + ": not covered by your package policy\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.verdict.Package = pkg
			report := pkgpolicy.Report{DenyUnchecked: tc.strict, NoPolicyNote: tc.note, Verdicts: []pkgpolicy.Verdict{tc.verdict}}
			var out bytes.Buffer

			err := enforcePackageRunReport(t.Context(), nil, &out, false, report, []string{"npm", "install", "example@1.0.0"}, "")

			require.Equal(t, tc.wantExit, ExitCodeForError(err))
			require.Equal(t, tc.want, out.String())
		})
	}
}

func TestLauncherListsOnlyTheBlockedPackages(t *testing.T) {
	verdict := func(name string, status pkgpolicy.Status, rule, problem string) pkgpolicy.Verdict {
		return pkgpolicy.Verdict{Package: pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: name, Version: "1.0.0"}, Status: status, Rule: rule, Problem: problem}
	}
	report := pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{
		verdict("evil", pkgpolicy.StatusBlocked, "malware", ""),
		verdict("remote", pkgpolicy.StatusUnchecked, "", "Nullify is unreachable"),
		verdict("fine", pkgpolicy.StatusAllowed, "", ""),
	}}
	var out bytes.Buffer

	err := evaluateAndEnforcePackageRun(t.Context(), &out, report, pkgpolicy.PolicySettings{EnforcementTier: pkgpolicy.TierAudit}, nil, []string{"npm", "ci"}, "")

	require.Equal(t, ExitFindings, ExitCodeForError(err))
	require.Equal(t, "npm evil 1.0.0: blocked by your package policy (rule malware)\n  Malware blocks cannot be overridden. Remove this version or update the dependency that requires it.\n", out.String())
}

func TestMandatoryPackageBlocksStopAgentAndLauncher(t *testing.T) {
	for _, rule := range []string{"malware", "canary", "tenant_deny"} {
		for _, tier := range []pkgpolicy.EnforcementTier{pkgpolicy.TierAudit, pkgpolicy.TierWarn, pkgpolicy.TierBlockWithOverride} {
			settings := pkgpolicy.PolicySettings{EnforcementTier: tier}
			v := pkgpolicy.VerdictFromDecision(pkgpolicy.Package{Ecosystem: pkgpolicy.EcosystemNPM, Name: "fixture", Version: "1.0.0"}, pkgpolicy.Decision{Action: "warn", Rule: rule, Requestable: true})
			report := pkgpolicy.Report{Verdicts: []pkgpolicy.Verdict{v}}
			gate, text := hookGateForReport(report, pkgpolicy.UnavailableWarn, settings)
			require.Equal(t, pkgpolicy.GateDeny, gate)
			require.NotContains(t, text, "--override-reason")
			for _, reason := range []string{"", "emergency release"} {
				var out bytes.Buffer
				err := evaluateAndEnforcePackageRun(t.Context(), &out, report, settings, nil, []string{"npm", "install", "fixture@1.0.0"}, reason)
				require.Error(t, err)
				require.Equal(t, ExitFindings, ExitCodeForError(err))
				require.NotContains(t, out.String(), "To override")
				require.NotContains(t, out.String(), "nullify packages request")
			}
		}
	}
}

func TestPackagesRequestHistory(t *testing.T) {
	const note = "Use a patched version.\n\tRetry the check."
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "pending" {
			_, _ = w.Write([]byte(`{"requests":[]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"requests": []map[string]any{{
			"id": "req_1", "state": "denied", "name": "example", "ecosystem": "pypi", "versionSpec": "==1.0",
			"rule": "vulnerability", "requesterKind": "device", "deviceId": "build-42", "requester": "alice",
			"reason": "Need it for CI", "requestedDays": 2, "decidedBy": "policy", "decisionNote": note,
		}, {
			"id": "req_2", "state": "approved", "name": "other", "ecosystem": "npm", "requesterKind": "user",
			"requester": "carol", "decidedBy": "bob", "exceptionState": "revoked", "rule": "cooldown",
		}}})
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, HTTPClient: srv.Client()}
	var out bytes.Buffer
	require.NoError(t, runPackagesRequestsList(t.Context(), &out, client, "pending", 20, false))
	require.Contains(t, out.String(), "nullify packages requests --state all")
	out.Reset()
	require.NoError(t, runPackagesRequestsList(t.Context(), &out, client, "all", 20, false))
	require.Equal(t, `req_1  denied  pypi:example@1.0  [vulnerability]
  Device: build-42  Unverified label: alice  Days requested: 2
  Reason: Need it for CI
  Decided by: workspace policy
  Decision note: Use a patched version. Retry the check.

req_2  approved  npm:other (all versions)  [cooldown]
  Requested by: carol
  Decided by: bob
  Exception: revoked
`, out.String())

	out.Reset()
	require.NoError(t, runPackagesRequestsList(t.Context(), &out, client, "all", 20, true))
	var result struct {
		Requests []struct {
			DecisionNote string `json:"decisionNote"`
			VersionSpec  string `json:"versionSpec"`
		} `json:"requests"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Len(t, result.Requests, 2)
	require.Equal(t, note, result.Requests[0].DecisionNote)
	require.Equal(t, "==1.0", result.Requests[0].VersionSpec)
}
