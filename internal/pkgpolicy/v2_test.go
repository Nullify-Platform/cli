package pkgpolicy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

	for _, hardRule := range []string{"malware", "canary", "tenant_deny", "reserved_name", "private_namespace", "cooldown_unknown"} {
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

	// Legacy v1 modes ("monitor", "enforce", "block") are rejected; only canonical 4 tiers are accepted.
	_, ok := ParseEnforcementTier("monitor")
	require.False(t, ok)
	_, ok = ParseEnforcementTier("enforce")
	require.False(t, ok)
	_, ok = ParseEnforcementTier("block")
	require.False(t, ok)
	tier, ok := ParseEnforcementTier("audit")
	require.True(t, ok)
	require.Equal(t, TierAudit, tier)
	tier, ok = ParseEnforcementTier("hard_block")
	require.True(t, ok)
	require.Equal(t, TierHardBlock, tier)

	// Unpinned / unchecked packages on non-managed developer machines are NOT non-overridable HardBlocked.
	unpinnedReport := Report{
		DenyUnchecked: false,
		Verdicts: []Verdict{{
			Package: Package{Ecosystem: EcosystemNPM, Name: "lodash"},
			Status:  StatusUnchecked,
			Problem: "pin an exact version",
		}},
	}
	unpinnedBWO := unpinnedReport.EvaluateTier(TierBlockWithOverride, false)
	require.True(t, unpinnedBWO.Allow)
	require.Empty(t, unpinnedBWO.HardBlocked)
	require.Len(t, unpinnedBWO.Warned, 1)

	unpinnedAudit := unpinnedReport.EvaluateTier(TierAudit, false)
	require.True(t, unpinnedAudit.Allow)
	require.True(t, unpinnedAudit.Silent)
	require.Len(t, unpinnedAudit.Audited, 1)

	managedUnpinned := Report{
		DenyUnchecked: true,
		Verdicts: []Verdict{{
			Package: Package{Ecosystem: EcosystemNPM, Name: "lodash"},
			Status:  StatusUnchecked,
			Problem: "pin an exact version",
		}},
	}
	for _, tier := range []EnforcementTier{TierAudit, TierWarn, TierBlockWithOverride, TierHardBlock} {
		managedEval := managedUnpinned.EvaluateTier(tier, false)
		require.False(t, managedEval.Allow, tier)
		require.False(t, managedEval.Overridable, tier)
		require.Equal(t, managedUnpinned.Verdicts, managedEval.HardBlocked)
	}

	// Malware verdict check.
	require.False(t, malwareReport.Verdicts[0].CanOverride(TierBlockWithOverride, true))
	require.True(t, cooldownReport.Verdicts[0].CanOverride(TierBlockWithOverride, false))
}

func TestOverridesAndPolicySettingsAPI(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var postedRaw map[string]any

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer secret-tok", r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/pkgfirewall/overrides":
			postedRaw = nil
			require.NoError(t, json.NewDecoder(r.Body).Decode(&postedRaw))
			if postedRaw["name"] == "fail-pkg" {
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
					"name":            postedRaw["name"],
					"version":         postedRaw["version"],
					"rule":            postedRaw["rule"],
					"reason":          postedRaw["reason"],
					"command":         postedRaw["command"],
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
						"name":            "fresh-pkg",
						"version":         "1.0.0",
						"rule":            "cooldown",
						"reason":          "Emergency prod patch",
						"enforcementTier": "block_with_override",
						"createdAt":       now,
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
		Ecosystem: "npm", Name: "evil", Version: "1.0.0", Rule: "malware", Reason: "valid length reason",
	})
	require.ErrorIs(t, err, ErrOverride)
	require.NotErrorIs(t, err, ErrFirewall)

	// Short reason refused.
	_, err = PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", Name: "fresh-pkg", Version: "1.0.0", Rule: "cooldown", Reason: "short",
	})
	require.ErrorIs(t, err, ErrInvalidOverrideReason)

	// Server error returns ErrOverride with detail (NOT ErrFirewall "the package policy could not be read").
	_, err = PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", Name: "fail-pkg", Version: "1.0.0", Rule: "cooldown", Reason: "Emergency prod patch",
	})
	require.ErrorIs(t, err, ErrOverride)
	require.NotErrorIs(t, err, ErrFirewall)
	require.ErrorContains(t, err, "rule is not overridable")

	// Valid override sends canonical name, version, command and unwraps {"override": {...}}.
	ev, err := PostOverride(t.Context(), client, OverrideRequest{
		Ecosystem: "npm", Name: "fresh-pkg", Version: "1.0.0", Rule: "cooldown", Reason: "Emergency prod patch", Command: "npm install fresh-pkg@1.0.0",
	})
	require.NoError(t, err)
	require.Equal(t, "ovr_123", ev.ID)
	require.Equal(t, "fresh-pkg", postedRaw["name"])
	require.Equal(t, "1.0.0", postedRaw["version"])
	require.Equal(t, "npm install fresh-pkg@1.0.0", postedRaw["command"])
	require.NotContains(t, postedRaw, "packageName")
	require.Equal(t, "Emergency prod patch", postedRaw["reason"])
	require.Equal(t, "user_dev_42", ev.UserID)
	require.Equal(t, "dev_9", ev.DeviceID)
	require.Equal(t, "block_with_override", ev.EnforcementTier)
	require.Equal(t, "fresh-pkg", ev.Name)
	require.Equal(t, "1.0.0", ev.Version)

	// List overrides decodes canonical {"overrides": [...]}.
	list, err := ListOverrides(t.Context(), client, 10)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "fresh-pkg", list[0].Name)
	require.Equal(t, "1.0.0", list[0].Version)
	require.Equal(t, "user_dev_42", list[0].UserID)
	require.Equal(t, "dev_9", list[0].DeviceID)
	require.Equal(t, "block_with_override", list[0].EnforcementTier)

	// FetchPolicySettings succeeds.
	settings, err := FetchPolicySettings(t.Context(), client)
	require.NoError(t, err)
	require.Equal(t, TierBlockWithOverride, settings.EnforcementTier)
	require.True(t, settings.AllowLicenseOverride)
	require.True(t, settings.OverrideNotifySecurity)
	require.Equal(t, "high", settings.VulnBlockSeverity)
	require.Equal(t, int64(9), settings.PolicyRevision)

	// Plain HTTP server must NOT receive the Bearer token (client.BearerAllowed enforced).
	var gotAuth string
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer plainSrv.Close()
	plainClient := &api.Client{BaseURL: plainSrv.URL, Token: "secret-tok", HTTPClient: plainSrv.Client()}
	_, err = FetchPolicySettings(t.Context(), plainClient)
	require.Error(t, err)
	require.Empty(t, gotAuth, "Bearer token must never be sent over plain HTTP")
}

func TestNewPackageManagerInterceptionsAndBrewfile(t *testing.T) {
	// Third-party brew tap flagged as unverified (problemOtherSource).
	pkgs, ok := ParseCommand("brew install evil/tap/backdoor")
	require.True(t, ok)
	require.Len(t, pkgs, 1)
	require.Equal(t, EcosystemBrew, pkgs[0].Ecosystem)
	require.Equal(t, problemOtherSource, pkgs[0].Problem)

	// Python flag variations before -m pip and flags before install.
	for _, cmd := range []string{
		"python3 -u -m pip install requests==2.32.3",
		"python3 -m pip --quiet install requests==2.32.3",
		"python3 -B -u -m pip --no-cache-dir install requests==2.32.3",
		"python3 -m uv pip install requests==2.32.3",
	} {
		pkgs, ok := ParseCommand(cmd)
		require.True(t, ok, cmd)
		require.Len(t, pkgs, 1, cmd)
		require.Equal(t, EcosystemPyPI, pkgs[0].Ecosystem)
		require.Equal(t, "requests", pkgs[0].Name)
		require.Equal(t, "2.32.3", pkgs[0].Version)
	}

	// go mod tidy, cargo update, brew bundle read project manifests.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.24\n\nrequire golang.org/x/text v0.20.0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"=1.0.200\"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "Brewfile"), []byte("# comment\ntap \"homebrew/core\"\ntap \"evil/tap\"\nbrew \"jq\"\ncask \"firefox\"\nbrew \"owner/custom/tool\"\n"), 0o600))

	goPkgs, ok := InstallPackages("go mod tidy", dir, false)
	require.True(t, ok)
	require.Len(t, goPkgs, 1)
	require.Equal(t, EcosystemGo, goPkgs[0].Ecosystem)
	require.Equal(t, "golang.org/x/text", goPkgs[0].Name)
	require.Equal(t, "v0.20.0", goPkgs[0].Version)

	cargoPkgs, ok := InstallPackages("cargo update", dir, false)
	require.True(t, ok)
	require.Len(t, cargoPkgs, 1)
	require.Equal(t, EcosystemCargo, cargoPkgs[0].Ecosystem)
	require.Equal(t, "serde", cargoPkgs[0].Name)
	require.Equal(t, "1.0.200", cargoPkgs[0].Version)

	brewPkgs, ok := InstallPackages("brew bundle", dir, false)
	require.True(t, ok)
	require.Len(t, brewPkgs, 4)
	names := make(map[string]string)
	for _, p := range brewPkgs {
		names[p.Name] = p.Problem
	}
	require.Equal(t, "", names["jq"])
	require.Equal(t, "", names["firefox"])
	require.Equal(t, problemOtherSource, names["evil/tap"])
	require.Equal(t, problemOtherSource, names["owner/custom/tool"])

	// Unpinned npm/pip installs allowed on non-managed checker when backend returns allow.
	var calls atomic.Int32
	fw := newFirewall(t, map[string]string{
		"lodash@":   `{"ecosystem":"npm","name":"lodash","packageVersion":"","action":"allow","rule":"","reason":"","requestable":false}`,
		"requests@": `{"ecosystem":"pypi","name":"requests","packageVersion":"","action":"allow","rule":"","reason":"","requestable":false}`,
	}, nil, &calls)
	checker := NewChecker(Config{Explainer: explainerFor(fw)})
	rep1, ok := checker.CheckCommand(context.Background(), "npm install lodash", "")
	require.True(t, ok)
	require.Equal(t, OutcomeAllowed, rep1.Outcome())
	rep2, ok := checker.CheckCommand(context.Background(), "pip install requests", "")
	require.True(t, ok)
	require.Equal(t, OutcomeAllowed, rep2.Outcome())
}

func TestPkgPolicySettingsCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "")

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"policyRevision": n,
			"policy": map[string]any{
				"enforcementTier":        "block_with_override",
				"overrideNotifySecurity": true,
			},
		})
	}))
	defer srv.Close()

	c := &api.Client{BaseURL: srv.URL, Token: "tok", DefaultParams: map[string]string{"githubOwnerId": "1"}, HTTPClient: srv.Client()}
	s1, err := FetchPolicySettingsCached(t.Context(), c)
	require.NoError(t, err)
	require.Equal(t, int64(1), s1.PolicyRevision)
	require.Equal(t, int32(1), hits.Load())

	// Second call hits 60s disk cache.
	s2, err := FetchPolicySettingsCached(t.Context(), c)
	require.NoError(t, err)
	require.Equal(t, int64(1), s2.PolicyRevision)
	require.Equal(t, int32(1), hits.Load())

	// WithNoCache bypasses disk cache.
	s3, err := FetchPolicySettingsCached(WithNoCache(t.Context()), c)
	require.NoError(t, err)
	require.Equal(t, int64(2), s3.PolicyRevision)
	require.Equal(t, int32(2), hits.Load())
}

func TestMandatoryPackageBlocksAcrossTiers(t *testing.T) {
	tiers := []EnforcementTier{"", TierAudit, TierWarn, TierBlockWithOverride, TierHardBlock}
	pkg := Package{Ecosystem: EcosystemNPM, Name: "example", Version: "1.0.0"}
	for _, rule := range []string{"malware", "tenant_deny", "canary", " MALWARE "} {
		for _, action := range []string{"allow", "audit", "warn", "block_with_override", "hide", "block"} {
			for _, tier := range tiers {
				v := VerdictFromDecision(pkg, Decision{
					Action: action, Rule: rule, EnforcementTier: tier, Overridable: true, Requestable: true, OpenRequest: &OpenRequest{RequestID: "stale"},
				})
				require.Equal(t, StatusBlocked, v.Status)
				require.Equal(t, "block", v.Action)
				require.Equal(t, TierHardBlock, v.EnforcementTier)
				require.False(t, v.Overridable)
				require.False(t, v.Requestable)
				require.Nil(t, v.OpenRequest)
				legacy := Verdict{Package: pkg, Status: StatusBlocked, Rule: rule, Action: action, EnforcementTier: tier}
				for _, policyTier := range tiers {
					report := Report{Verdicts: []Verdict{legacy}}
					eval := report.EvaluateTier(policyTier, true)
					require.Equal(t, TierHardBlock, eval.Tier)
					require.False(t, eval.Allow)
					require.False(t, eval.Silent)
					require.False(t, eval.Overridable)
					require.Equal(t, report.Verdicts, eval.HardBlocked)
				}
			}
		}
	}
}
