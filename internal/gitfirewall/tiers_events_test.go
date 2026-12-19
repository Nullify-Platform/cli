package gitfirewall

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestDecodePolicyV2AndV1BackwardCompat(t *testing.T) {
	p := offPolicy()
	p.Revision = 12
	p.CodeVulns = BlockWithOverride
	p.Secrets = Block
	p.Automation = Audit
	p.Dependencies = Warn
	p.VulnMinSeverity = "high"
	p.ProtectedRefPatterns = []string{"prod/**", "hotfix/*"}
	p.OverrideNotifySecurity = true

	raw, err := json.Marshal(map[string]any{"revision": 12, "policy": p})
	require.NoError(t, err)
	decoded, err := decodePolicy(raw)
	require.NoError(t, err)
	require.Equal(t, p, decoded)

	block, blockOverride, warn, audit, off := decoded.RuleBreakdown()
	require.Equal(t, 1, block)
	require.Equal(t, 1, blockOverride)
	require.Equal(t, 1, warn)
	require.Equal(t, 1, audit)
	require.Equal(t, 8, off)

	// V1 policy omitting codeVulns and extra fields decodes cleanly with CodeVulns defaulting to Off.
	v1Raw := []byte(`{"revision":3,"policy":{"version":1,"kind":"git-firewall-policy","owners":"","domains":"","destination":"off","signatures":"off","author":"off","committer":"off","protectedRefs":"off","secrets":"block","dependencies":"off","packages":"off","integrity":"off","automation":"off","incomplete":"off"}}`)
	v1Decoded, err := decodePolicy(v1Raw)
	require.NoError(t, err)
	require.Equal(t, Off, v1Decoded.CodeVulns)
	require.Equal(t, Block, v1Decoded.Secrets)

	// Invalid vulnMinSeverity is rejected.
	badSev := strings.Replace(string(raw), `"high"`, `"extreme"`, 1)
	_, err = decodePolicy([]byte(badSev))
	require.ErrorIs(t, err, errPolicy)
}

func TestFiveTierEvaluationAndProtectedRefPatterns(t *testing.T) {
	dir, base, _, tip := historyFixture(t)
	updates := []Update{{Old: base, New: tip, Ref: "refs/heads/prod/deploy"}}

	t.Run("audit tier is silent and does not block", func(t *testing.T) {
		p := offPolicy()
		p.Automation = Audit
		res := p.Evaluate(t.Context(), dir, "", updates, nil, nil)
		require.False(t, res.Blocked)
		require.Empty(t, res.Findings)
		require.NotEmpty(t, res.AuditFindings)
	})

	t.Run("warn and monitor tiers emit visible findings and do not block", func(t *testing.T) {
		for _, mode := range []Mode{Warn, Monitor} {
			p := offPolicy()
			p.Automation = mode
			res := p.Evaluate(t.Context(), dir, "", updates, nil, nil)
			require.False(t, res.Blocked)
			require.NotEmpty(t, res.Findings)
			require.NotEmpty(t, res.WarnFindings)
		}
	})

	t.Run("block_with_override sets OverridableOnly", func(t *testing.T) {
		p := offPolicy()
		p.ProtectedRefs = BlockWithOverride
		p.ProtectedRefPatterns = []string{"prod/**"}
		res := p.Evaluate(t.Context(), dir, "", updates, nil, nil)
		require.True(t, res.Blocked)
		require.True(t, res.OverridableOnly)
		require.Equal(t, []string{"protectedRefs"}, res.OverridableRules)
	})

	t.Run("mixed block_with_override and hard block refuses break-glass override", func(t *testing.T) {
		p := offPolicy()
		p.ProtectedRefs = BlockWithOverride
		p.ProtectedRefPatterns = []string{"prod/**"}
		p.Secrets = Block
		secretCheck := func(context.Context, []Change) ([]Finding, error) {
			return []Finding{{"secrets", "hard blocked secret"}}, nil
		}
		res := p.Evaluate(t.Context(), dir, "", updates, secretCheck, nil)
		require.True(t, res.Blocked)
		require.False(t, res.OverridableOnly)
		require.Equal(t, []string{"protectedRefs", "secrets"}, res.BlockedRules)
		require.Equal(t, []string{"protectedRefs"}, res.OverridableRules)
	})
}

func TestReportDecisionEventsAndFailClosedOverride(t *testing.T) {
	var mu sync.Mutex
	var received []Event
	statusCode := http.StatusOK

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/admin/git-firewall/events", r.URL.Path)
		require.Equal(t, "Bearer tok", r.Header.Get("Authorization"))
		var ev Event
		require.NoError(t, json.NewDecoder(r.Body).Decode(&ev))
		mu.Lock()
		code := statusCode
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	policy := offPolicy()
	policy.Revision = 5
	policy.OverrideNotifySecurity = true

	// 1. Audit + warn + override succeeds and posts all 3 events.
	decision := Decision{
		Blocked:          true,
		OverridableOnly:  true,
		AuditFindings:    []Finding{{"automation", "audit note"}},
		WarnFindings:     []Finding{{"dependencies", "warn note"}},
		BlockedFindings:  []Finding{{"codeVulns", "eval detected"}},
		BlockedRules:     []string{"codeVulns"},
		OverridableRules: []string{"codeVulns"},
	}
	overridden, err := ReportDecisionEvents(t.Context(), client, policy, "commit", "github.com/acme/app", nil, decision, "emergency hotfix INC-42")
	require.NoError(t, err)
	require.True(t, overridden)

	mu.Lock()
	require.Len(t, received, 3)
	require.Equal(t, "audit", received[0].Action)
	require.Equal(t, "warn", received[1].Action)
	require.Equal(t, "override", received[2].Action)
	require.Equal(t, "emergency hotfix INC-42", received[2].OverrideReason)
	received = nil
	statusCode = http.StatusInternalServerError
	mu.Unlock()

	// 2. Short override reason is rejected.
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "commit", "github.com/acme/app", nil, decision, "short")
	require.ErrorIs(t, err, ErrInvalidOverrideReason)
	require.False(t, overridden)

	// 3. Server error on override FAILS CLOSED when OverrideNotifySecurity is true.
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "push", "github.com/acme/app", nil, decision, "emergency hotfix INC-43")
	require.ErrorIs(t, err, ErrOverrideNotificationRequired)
	require.False(t, overridden)

	// 4. Server error on audit/warn is FAIL-OPEN.
	warnOnly := Decision{
		Blocked:       false,
		AuditFindings: []Finding{{"automation", "audit"}},
		WarnFindings:  []Finding{{"codeVulns", "warn"}},
	}
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "commit", "github.com/acme/app", nil, warnOnly, "")
	require.NoError(t, err)
	require.False(t, overridden)

	// 5. Server error on override fails open when OverrideNotifySecurity is false.
	policy.OverrideNotifySecurity = false
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "push", "github.com/acme/app", nil, decision, "emergency hotfix INC-44")
	require.NoError(t, err)
	require.True(t, overridden)
}

func TestEvaluateStagedAndCommitMessage(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")

	// Unborn HEAD initial commit with vulnerable Go code staged.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nvar x = &tls.Config{InsecureSkipVerify: true}\n"), 0600))
	git("add", "main.go")

	p := offPolicy()
	p.CodeVulns = BlockWithOverride
	p.Secrets = Block

	res := p.EvaluateStaged(t.Context(), dir, func(context.Context, []Change) ([]Finding, error) { return nil, nil }, nil)
	require.True(t, res.Blocked)
	require.True(t, res.OverridableOnly)
	require.Equal(t, []string{"codeVulns"}, res.OverridableRules)

	// Commit message check catches secrets.
	msgRes := p.EvaluateCommitMessage(t.Context(), []byte("add feature\n"), func(_ context.Context, changes []Change) ([]Finding, error) {
		require.Len(t, changes, 1)
		require.Equal(t, "COMMIT_EDITMSG", changes[0].Path)
		return []Finding{{"secrets", "credential in commit message"}}, nil
	})
	require.True(t, msgRes.Blocked)
	require.False(t, msgRes.OverridableOnly)
	require.Equal(t, []string{"secrets"}, msgRes.BlockedRules)
}

func TestApprovalWidenedToAllOverridableRules(t *testing.T) {
	for _, rule := range []string{
		"secrets", "codeVulns", "dependencies", "packages", "integrity",
		"automation", "signatures", "destination", "protectedRefs", "author", "committer",
		"code_vulns", "protected_refs",
	} {
		require.True(t, approvableRule(rule), rule)
	}
	require.False(t, approvableRule("incomplete"))
	require.False(t, approvableRule("unknown"))
}
