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
	p.Incomplete = Block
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
	require.Equal(t, 2, block)
	require.Equal(t, 1, blockOverride)
	require.Equal(t, 1, warn)
	require.Equal(t, 1, audit)
	require.Equal(t, 7, off)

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

	t.Run("warn tier emits visible findings and does not block", func(t *testing.T) {
		p := offPolicy()
		p.Automation = Warn
		res := p.Evaluate(t.Context(), dir, "", updates, nil, nil)
		require.False(t, res.Blocked)
		require.NotEmpty(t, res.Findings)
		require.NotEmpty(t, res.WarnFindings)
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
	var rawBodies []map[string]any
	statusCode := http.StatusOK

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/admin/git-firewall/events", r.URL.Path)
		require.Equal(t, "Bearer tok", r.Header.Get("Authorization"))
		var raw map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&raw))
		b, err := json.Marshal(raw)
		require.NoError(t, err)
		var ev Event
		require.NoError(t, json.Unmarshal(b, &ev))
		mu.Lock()
		code := statusCode
		received = append(received, ev)
		rawBodies = append(rawBodies, raw)
		mu.Unlock()
		w.WriteHeader(code)
		if code == http.StatusOK {
			raw["id"] = "fixture"
			_ = json.NewEncoder(w).Encode(map[string]any{"event": raw})
		}
	}))
	defer srv.Close()

	client := &api.Client{BaseURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	policy := offPolicy()
	policy.Revision = 5
	policy.OverrideNotifySecurity = true

	// 1. Audit + warn + multi-rule override succeeds and posts one event per violated rule matching RecordGitFirewallEventInput.
	decision := Decision{
		Blocked:         true,
		OverridableOnly: true,
		AuditFindings:   []Finding{{"automation", "audit note"}},
		WarnFindings:    []Finding{{"dependencies", "warn note"}},
		BlockedFindings: []Finding{
			{"codeVulns", "eval detected"},
			{"protectedRefs", "protected branch"},
		},
		BlockedRules:     []string{"codeVulns", "protectedRefs"},
		OverridableRules: []string{"codeVulns", "protectedRefs"},
	}
	updates := []Update{{Old: "0000000000000000000000000000000000000000", New: "abcdef1234567890abcdef1234567890abcdef12", Ref: "refs/heads/main"}}
	overridden, err := ReportDecisionEvents(t.Context(), client, policy, "push", "github.com/acme/app", updates, decision, "emergency hotfix INC-42")
	require.NoError(t, err)
	require.True(t, overridden)

	mu.Lock()
	require.Len(t, received, 4)
	require.Equal(t, "audit", received[0].Action)
	require.Equal(t, "automation", received[0].Rule)
	require.Equal(t, "push", received[0].Command)
	require.Equal(t, "github.com/acme/app", received[0].Repository)
	require.Equal(t, "refs/heads/main", received[0].RefName)
	require.Equal(t, "abcdef1234567890abcdef1234567890abcdef12", received[0].CommitSHA)
	require.Equal(t, "audit note", received[0].Summary)

	require.Equal(t, "warn", received[1].Action)
	require.Equal(t, "dependencies", received[1].Rule)
	require.Equal(t, "warn note", received[1].Summary)

	require.Equal(t, "override", received[2].Action)
	require.Equal(t, "codeVulns", received[2].Rule)
	require.Equal(t, "emergency hotfix INC-42", received[2].OverrideReason)
	require.Equal(t, "eval detected", received[2].Summary)

	require.Equal(t, "override", received[3].Action)
	require.Equal(t, "protectedRefs", received[3].Rule)
	require.Equal(t, "emergency hotfix INC-42", received[3].OverrideReason)
	require.Equal(t, "protected branch", received[3].Summary)

	// Verify wire keys match monorepo RecordGitFirewallEventInput (no legacy phase/rules fields).
	for _, body := range rawBodies {
		require.Contains(t, body, "repository")
		require.Contains(t, body, "command")
		require.Contains(t, body, "rule")
		require.Contains(t, body, "action")
		require.NotContains(t, body, "phase")
		require.NotContains(t, body, "rules")
	}
	received = nil
	rawBodies = nil
	mu.Unlock()

	// 1b. Empty repository falls back to a non-empty local repository name.
	blockDecision := Decision{
		Blocked:         true,
		BlockedFindings: []Finding{{"secrets", "token found"}},
		BlockedRules:    []string{"secrets"},
	}
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "commit", "", nil, blockDecision, "")
	require.NoError(t, err)
	require.False(t, overridden)
	mu.Lock()
	require.Len(t, received, 1)
	require.NotEmpty(t, received[0].Repository)
	require.Equal(t, "commit", received[0].Command)
	require.Equal(t, "secrets", received[0].Rule)
	require.Equal(t, "block", received[0].Action)
	received = nil
	rawBodies = nil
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

	// 5. Server error on override ALWAYS fails closed even when OverrideNotifySecurity is false.
	policy.OverrideNotifySecurity = false
	overridden, err = ReportDecisionEvents(t.Context(), client, policy, "push", "github.com/acme/app", nil, decision, "emergency hotfix INC-44")
	require.ErrorIs(t, err, ErrOverrideNotificationRequired)
	require.False(t, overridden)

	// 6. Plain HTTP server must never receive the Bearer token (client.BearerAllowed enforced).
	var plainAuth string
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()
	plainClient := &api.Client{BaseURL: plainSrv.URL, Token: "tok", HTTPClient: plainSrv.Client()}
	require.NoError(t, PostEvent(t.Context(), plainClient, Event{
		Repository: "github.com/acme/app", Command: "push", Rule: "automation", Action: "audit",
	}))
	require.Empty(t, plainAuth, "Bearer token must never be sent over plain HTTP")
}

func TestGitOverrideRequiresMatchingReceipt(t *testing.T) {
	for _, body := range []string{"", "{}", `{"event":{"id":"other","repository":"github.com/acme/other","command":"push","action":"override","rule":"automation","overrideReason":"urgent release"}}`} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()

		client := &api.Client{BaseURL: srv.URL, Token: "fixture", HTTPClient: srv.Client()}
		decision := Decision{Blocked: true, OverridableOnly: true, OverridableRules: []string{"automation"}}
		overridden, err := ReportDecisionEvents(t.Context(), client, offPolicy(), "push", "github.com/acme/app", nil, decision, "urgent release")
		require.ErrorIs(t, err, ErrOverrideNotificationRequired)
		require.False(t, overridden)
	}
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
		"codeVulns", "dependencies", "packages",
		"automation", "signatures", "destination", "protectedRefs", "author", "committer",
	} {
		require.True(t, approvableRule(rule), rule)
	}
	for _, rule := range []string{"secrets", "integrity", "incomplete", "unknown", "code_vulns", "protected_refs"} {
		require.False(t, approvableRule(rule), rule)
	}
}

func TestSecretTriageUnavailableRespectsBlockWithOverride(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Test", "-c", "user.email=test@example.com"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	git("init", "-q")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.env"), []byte("API_KEY=not-triaged\n"), 0600))
	git("add", "app.env")

	triageUnavailableCheck := func(context.Context, []Change) ([]Finding, error) {
		return []Finding{
			{Rule: "secrets", Message: "possible api-key credential"},
			{Rule: "incomplete", Message: "Secret triage is unavailable. Review the reported credentials and retry."},
		}, nil
	}

	t.Run("secrets and integrity are non-overridable by default", func(t *testing.T) {
		pSec := offPolicy()
		pSec.Secrets = BlockWithOverride
		pSec.Incomplete = Off
		secRes := pSec.EvaluateStaged(t.Context(), dir, func(context.Context, []Change) ([]Finding, error) {
			return []Finding{{Rule: "secrets", Message: "possible api-key credential"}}, nil
		}, nil)
		require.True(t, secRes.Blocked)
		require.False(t, secRes.OverridableOnly)
		require.Empty(t, secRes.OverridableRules)
		require.Equal(t, []string{"secrets"}, secRes.BlockedRules)

		pInt := offPolicy()
		pInt.Integrity = BlockWithOverride
		pInt.Incomplete = Off
		intRes := pInt.EvaluateStaged(t.Context(), dir, nil, func(context.Context, []Change) ([]Finding, error) {
			return []Finding{{Rule: "integrity", Message: "digest mismatch"}}, nil
		})
		require.True(t, intRes.Blocked)
		require.False(t, intRes.OverridableOnly)
		require.Empty(t, intRes.OverridableRules)
		require.Equal(t, []string{"integrity"}, intRes.BlockedRules)
	})

	t.Run("secrets and integrity are never overridable even with incomplete=off", func(t *testing.T) {
		for _, incompleteMode := range []Mode{Off, Audit, Warn, BlockWithOverride, Block} {
			p := offPolicy()
			p.Secrets = BlockWithOverride
			p.Incomplete = incompleteMode

			res := p.EvaluateStaged(t.Context(), dir, triageUnavailableCheck, nil)
			require.True(t, res.Blocked)
			require.False(t, res.OverridableOnly)
			require.ElementsMatch(t, []string{"incomplete", "secrets"}, res.BlockedRules)
			require.NotContains(t, res.OverridableRules, "secrets")
		}
	})

	t.Run("incomplete check stays non-overridable", func(t *testing.T) {
		pushDir, base, _, tip := historyFixture(t)
		updates := []Update{{Old: base, New: tip, Ref: "refs/heads/feature/triage"}}

		p := offPolicy()
		p.Dependencies = BlockWithOverride
		p.Incomplete = Off

		res := p.Evaluate(t.Context(), pushDir, "", updates, nil, func(context.Context, []Change) ([]Finding, error) {
			return []Finding{{Rule: "incomplete", Message: "dependency check timed out"}}, nil
		})
		require.True(t, res.Blocked)
		require.False(t, res.OverridableOnly)
		require.Empty(t, res.OverridableRules)
		require.Equal(t, []string{"incomplete"}, res.BlockedRules)
	})

	t.Run("push evaluate secrets=block incomplete=off stays hard block", func(t *testing.T) {
		pushDir, base, _, tip := historyFixture(t)
		updates := []Update{{Old: base, New: tip, Ref: "refs/heads/feature/triage"}}

		p := offPolicy()
		p.Secrets = Block
		p.Incomplete = Off

		res := p.Evaluate(t.Context(), pushDir, "", updates, triageUnavailableCheck, nil)
		require.True(t, res.Blocked)
		require.False(t, res.OverridableOnly)
	})
}

func TestGitEventsNeverOverrideRequiredBlocks(t *testing.T) {
	for _, rule := range []string{"secrets", "integrity", "incomplete"} {
		d := Decision{Blocked: true, OverridableOnly: true, OverridableRules: []string{rule}}
		overridden, err := ReportDecisionEvents(t.Context(), nil, offPolicy(), "push", "", nil, d, "emergency release")
		require.ErrorContains(t, err, "cannot override")
		require.False(t, overridden)
	}
}
