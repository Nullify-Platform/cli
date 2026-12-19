package pkgpolicy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestBrewEcosystemAndCommands(t *testing.T) {
	eco, err := ParseEcosystem("brew")
	require.NoError(t, err)
	require.Equal(t, EcosystemBrew, eco)
	require.True(t, eco.Covered())

	eco2, err := ParseEcosystem("homebrew")
	require.NoError(t, err)
	require.Equal(t, EcosystemBrew, eco2)

	spec, err := ParseSpec("brew:python@3.12")
	require.NoError(t, err)
	require.Equal(t, EcosystemBrew, spec.Ecosystem)
	require.Equal(t, "python", spec.Name)
	require.Equal(t, "3.12", spec.Version)

	tests := []struct {
		name      string
		cmd       string
		wantNames []string
		wantVers  []string
		wantProb  string
	}{
		{name: "brew install formula", cmd: "brew install jq", wantNames: []string{"jq"}, wantVers: []string{""}},
		{name: "brew install cask", cmd: "brew install --cask firefox", wantNames: []string{"firefox"}, wantVers: []string{""}},
		{name: "brew install versioned formula", cmd: "brew install python@3.12", wantNames: []string{"python"}, wantVers: []string{"3.12"}},
		{name: "brew install core tap prefix", cmd: "brew install homebrew/core/ripgrep", wantNames: []string{"ripgrep"}, wantVers: []string{""}},
		{name: "brew reinstall multiple", cmd: "brew reinstall fd bat", wantNames: []string{"fd", "bat"}, wantVers: []string{"", ""}},
		{name: "brew upgrade formula", cmd: "brew upgrade curl", wantNames: []string{"curl"}, wantVers: []string{""}},
		{name: "brew local ruby formula is unverified", cmd: "brew install ./evil.rb", wantNames: []string{"./evil.rb"}, wantProb: problemLocal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgs, ok := ParseCommand(tt.cmd)
			require.True(t, ok, tt.cmd)
			require.Len(t, pkgs, len(tt.wantNames))
			for i, name := range tt.wantNames {
				require.Equal(t, EcosystemBrew, pkgs[i].Ecosystem)
				require.Equal(t, name, pkgs[i].Name)
				if tt.wantProb != "" {
					require.Equal(t, tt.wantProb, pkgs[i].Problem)
				} else {
					require.Empty(t, pkgs[i].Problem)
					require.Equal(t, tt.wantVers[i], pkgs[i].Version)
				}
			}
		})
	}

	// Unpinned brew formula is allowed when explainer returns allow.
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{
		"jq@": `{"ecosystem":"brew","name":"jq","packageVersion":"","action":"allow","rule":"","reason":"","requestable":false}`,
	}, nil, &calls)
	checker := NewChecker(Config{Explainer: explainerFor(fw)})
	rep, ok := checker.CheckCommand(context.Background(), "brew install jq", "")
	require.True(t, ok)
	require.Equal(t, OutcomeAllowed, rep.Outcome())
}

func TestEnforcementTiersAndNonOverridableRules(t *testing.T) {
	cooldownReport := Report{
		Verdicts: []Verdict{{
			Package:     Package{Ecosystem: EcosystemNPM, Name: "fresh-pkg", Version: "1.0.0"},
			Status:      StatusBlocked,
			Action:      "hide",
			Rule:        "cooldown",
			Reason:      "Published 2 hours ago",
			Requestable: true,
		}},
	}
	malwareReport := Report{
		Verdicts: []Verdict{{
			Package:     Package{Ecosystem: EcosystemNPM, Name: "evil-pkg", Version: "1.0.0"},
			Status:      StatusBlocked,
			Action:      "block",
			Rule:        "malware",
			Reason:      "Known malware",
			Requestable: false,
		}},
	}

	// Audit tier: allow silently.
	auditEval := cooldownReport.EvaluateTier(TierAudit, false)
	require.True(t, auditEval.Allow)
	require.True(t, auditEval.Silent)
	require.Len(t, auditEval.Audited, 1)

	// Warn tier: allow with warning.
	warnEval := cooldownReport.EvaluateTier(TierWarn, false)
	require.True(t, warnEval.Allow)
	require.False(t, warnEval.Silent)
	require.Len(t, warnEval.Warned, 1)

	// BlockWithOverride tier: cooldown is overridable, malware/canary/tenant_deny are NOT.
	bwoEval := cooldownReport.EvaluateTier(TierBlockWithOverride, false)
	require.False(t, bwoEval.Allow)
	require.True(t, bwoEval.Overridable)
	require.Empty(t, bwoEval.HardBlocked)

	for _, hardRule := range []string{"malware", "canary", "tenant_deny"} {
		require.True(t, NonOverridableRule(hardRule))
		require.False(t, CanOverrideRule(hardRule, true))
		r := Report{Verdicts: []Verdict{{
			Package: Package{Ecosystem: EcosystemNPM, Name: "bad", Version: "1.0.0"},
			Status:  StatusBlocked,
			Action:  "block",
			Rule:    hardRule,
		}}}
		ev := r.EvaluateTier(TierBlockWithOverride, true)
		require.False(t, ev.Allow)
		require.False(t, ev.Overridable)
		require.Len(t, ev.HardBlocked, 1)
	}

	// License rules respect allowLicenseOverride.
	for _, licRule := range []string{"license", "license_unknown"} {
		require.False(t, CanOverrideRule(licRule, false))
		require.True(t, CanOverrideRule(licRule, true))
		v := Verdict{
			Package: Package{Ecosystem: EcosystemNPM, Name: "gpl-pkg", Version: "1.0.0"},
			Status:  StatusBlocked,
			Action:  "block",
			Rule:    licRule,
		}
		require.False(t, v.CanOverride(TierBlockWithOverride, false))
		require.True(t, v.CanOverride(TierBlockWithOverride, true))

		r := Report{Verdicts: []Verdict{v}}
		deniedEval := r.EvaluateTier(TierBlockWithOverride, false)
		require.False(t, deniedEval.Allow)
		require.False(t, deniedEval.Overridable)
		require.Len(t, deniedEval.HardBlocked, 1)

		allowedEval := r.EvaluateTier(TierBlockWithOverride, true)
		require.False(t, allowedEval.Allow)
		require.True(t, allowedEval.Overridable)
		require.Empty(t, allowedEval.HardBlocked)
	}

	// HardBlock tier: nothing is overridable.
	hardEval := cooldownReport.EvaluateTier(TierHardBlock, true)
	require.False(t, hardEval.Allow)
	require.False(t, hardEval.Overridable)
	require.Len(t, hardEval.HardBlocked, 1)

	// Legacy tier parsing.
	tier, ok := ParseEnforcementTier("monitor")
	require.True(t, ok)
	require.Equal(t, TierWarn, tier)
	tier, ok = ParseEnforcementTier("enforce")
	require.True(t, ok)
	require.Equal(t, TierHardBlock, tier)

	// Malware verdict check.
	require.False(t, malwareReport.Verdicts[0].CanOverride(TierBlockWithOverride, true))
	require.True(t, cooldownReport.Verdicts[0].CanOverride(TierBlockWithOverride, false))
}

func TestOverridesAndPolicySettingsAPI(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var postedRaw map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer secret-tok", r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/pkgfirewall/overrides":
			postedRaw = nil
			require.NoError(t, json.NewDecoder(r.Body).Decode(&postedRaw))
			if postedRaw["packageName"] == "fail-pkg" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"rule is not overridable"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"override": map[string]any{
					"id":              "ovr_123",
					"userId":          "user_dev_42",
					"deviceId":        "dev_9",
					"ecosystem":       postedRaw["ecosystem"],
					"packageName":     postedRaw["packageName"],
					"packageVersion":  postedRaw["packageVersion"],
					"rule":            postedRaw["rule"],
					"reason":          postedRaw["reason"],
					"enforcementTier": "block_with_override",
					"createdAt":       now,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/overrides":
			require.Equal(t, "10", r.URL.Query().Get("limit"))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"overrides": []map[string]any{
					{
						"id":              "ovr_123",
						"userId":          "user_dev_42",
						"deviceId":        "dev_9",
						"ecosystem":       "npm",
						"packageName":     "fresh-pkg",
						"packageVersion":  "1.0.0",
						"rule":            "cooldown",
						"reason":          "Emergency prod patch",
						"enforcementTier": "block_with_override",
						"createdAt":       now,
					},
					{
						"id":             "ovr_legacy",
						"ecosystem":      "pypi",
						"name":           "legacy-pkg",
						"packageVersion": "2.0.0",
						"rule":           "license",
						"reason":         "Legacy record",
						"actor":          "legacy@acme.com",
						"createdAt":      now,
					},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/pkgfirewall/policy":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"policyRevision": 9,
				"gatewayHost":    "gw.acme.nullify.ai",
				"policy": map[string]any{
					"enforcementTier":        "block_with_override",
					"allowLicenseOverride":   true,
					"overrideNotifySecurity": true,
					"vulnBlockSeverity":      "high",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "secret-tok", HTTPClient: srv.Client()}

	// Non-overridable malware rule refused client-side before POST with ErrOverride (not ErrFirewall).
	_, err := PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", PackageName: "evil", PackageVersion: "1.0.0", Rule: "malware", Reason: "valid length reason",
	})
	require.ErrorIs(t, err, ErrOverride)
	require.NotErrorIs(t, err, ErrFirewall)

	// Short reason refused.
	_, err = PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", PackageName: "fresh-pkg", PackageVersion: "1.0.0", Rule: "cooldown", Reason: "short",
	})
	require.ErrorIs(t, err, ErrInvalidOverrideReason)

	// Server error returns ErrOverride with detail (NOT ErrFirewall "the package policy could not be read").
	_, err = PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", PackageName: "fail-pkg", PackageVersion: "1.0.0", Rule: "cooldown", Reason: "Emergency prod patch",
	})
	require.ErrorIs(t, err, ErrOverride)
	require.NotErrorIs(t, err, ErrFirewall)
	require.ErrorContains(t, err, "rule is not overridable")

	// Valid override sends packageName (not legacy name) and unwraps {"override": {...}}.
	ev, err := PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", PackageName: "fresh-pkg", PackageVersion: "1.0.0", Rule: "cooldown", Reason: "Emergency prod patch", Command: "npm install fresh-pkg@1.0.0",
	})
	require.NoError(t, err)
	require.Equal(t, "ovr_123", ev.ID)
	require.Equal(t, "fresh-pkg", postedRaw["packageName"])
	require.NotContains(t, postedRaw, "name")
	require.Equal(t, "Emergency prod patch", postedRaw["reason"])
	require.Equal(t, "user_dev_42", ev.UserID)
	require.Equal(t, "dev_9", ev.DeviceID)
	require.Equal(t, "block_with_override", ev.EnforcementTier)
	require.Equal(t, "fresh-pkg", ev.EffectivePackageName())
	require.Equal(t, "user_dev_42", ev.EffectiveActor())

	// List overrides decodes both monorepo schema (packageName, userId) and legacy fallback (name, actor).
	list, err := ListOverrides(t.Context(), client, 10)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "fresh-pkg", list[0].EffectivePackageName())
	require.Equal(t, "user_dev_42", list[0].EffectiveActor())
	require.Equal(t, "dev_9", list[0].DeviceID)
	require.Equal(t, "block_with_override", list[0].EnforcementTier)
	require.Equal(t, "legacy-pkg", list[1].EffectivePackageName())
	require.Equal(t, "legacy@acme.com", list[1].EffectiveActor())

	// FetchPolicySettings succeeds.
	settings, err := FetchPolicySettings(t.Context(), client)
	require.NoError(t, err)
	require.Equal(t, TierBlockWithOverride, settings.EnforcementTier)
	require.True(t, settings.AllowLicenseOverride)
	require.True(t, settings.OverrideNotifySecurity)
	require.Equal(t, "high", settings.VulnBlockSeverity)
	require.Equal(t, int64(9), settings.PolicyRevision)
}
