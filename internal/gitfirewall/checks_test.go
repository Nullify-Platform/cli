package gitfirewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIncompleteCheckDiagnostics(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{"deadline", fmt.Errorf("private details: %w", context.DeadlineExceeded), "timed out"},
		{"canceled", fmt.Errorf("private details: %w", context.Canceled), "was canceled"},
		{"unknown", errors.New("private details"), "did not complete"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := offPolicy()
			p.Secrets = BlockWithOverride
			d := p.EvaluateCommitMessage(t.Context(), []byte("test"), func(context.Context, []Change) ([]Finding, error) {
				return []Finding{{"secrets", "earlier result"}}, tt.err
			})
			require.True(t, d.Blocked)
			require.False(t, d.OverridableOnly)
			require.Empty(t, d.ApprovalRules())
			require.Equal(t, []string{"incomplete", "secrets"}, d.BlockedRules)
			require.Len(t, d.BlockedFindings, 2)
			require.Equal(t, "earlier result", d.BlockedFindings[1].Message)
			require.Contains(t, d.BlockedFindings[0].Message, tt.want)
			require.NotContains(t, d.BlockedFindings[0].Message, "private details")
		})
	}
}

func TestIncompleteCheckPolicy(t *testing.T) {
	for _, mode := range []Mode{Off, Audit, Warn, BlockWithOverride, Block} {
		t.Run(string(mode), func(t *testing.T) {
			p := offPolicy()
			p.Secrets = Warn
			p.Incomplete = mode
			d := p.EvaluateCommitMessage(t.Context(), []byte("test"), nil)
			require.Equal(t, mode == Block || mode == BlockWithOverride, d.Blocked)
			require.False(t, d.OverridableOnly)
			require.Equal(t, mode == Warn, len(d.WarnFindings) > 0)
			require.Equal(t, mode == Audit, len(d.AuditFindings) > 0)
			if mode == Off {
				require.Empty(t, d.Findings)
			}
		})
	}
}

func TestInterruptedGitChecks(t *testing.T) {
	dir, base, _, tip := historyFixture(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("documentation"), 0600))
	require.NoError(t, exec.CommandContext(t.Context(), "git", "-C", dir, "add", "README.md").Run())

	p := offPolicy()
	p.Secrets = Block
	updates := []Update{{New: tip, Old: base, Ref: "refs/heads/topic"}}
	for _, phase := range []string{"staged", "message", "push", "approval"} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			check := func(context.Context, []Change) ([]Finding, error) {
				calls++
				cancel()
				return nil, nil
			}
			var d Decision
			switch phase {
			case "staged":
				d = p.EvaluateStaged(ctx, dir, check, nil)
			case "message":
				d = p.EvaluateCommitMessage(ctx, []byte("test"), check)
			case "push":
				d = p.Evaluate(ctx, dir, "", updates, check, nil)
			case "approval":
				d = p.EvaluateForApproval(ctx, dir, "", updates, check, nil)
			}
			require.Equal(t, 1, calls)
			require.True(t, d.Blocked)
			require.False(t, d.OverridableOnly)
			require.Empty(t, d.ApprovalRules())
			require.Equal(t, []Finding{{"incomplete", "Secret detection or triage was canceled."}}, d.BlockedFindings)
		})
	}
}

func TestSpecificTriageFailureSurvivesCancellation(t *testing.T) {
	p := offPolicy()
	p.Secrets = Block
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := p.EvaluateCommitMessage(ctx, []byte("test"), func(ctx context.Context, _ []Change) ([]Finding, error) {
		cancel()
		return []Finding{{"incomplete", triageFailureMessage(ctx, ErrTriageSession)}}, nil
	})
	require.True(t, d.Blocked)
	require.Equal(t, []Finding{{"incomplete", "Secret triage was canceled."}}, d.BlockedFindings)
	require.Equal(t, "Secret triage was canceled.", triageFailureMessage(t.Context(), fmt.Errorf("private details: %w", context.Canceled)))

	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Minute))
	defer stop()
	require.Contains(t, triageFailureMessage(expired, ErrTriageSend), "timed out")
	d = p.EvaluateCommitMessage(expired, []byte("test"), func(context.Context, []Change) ([]Finding, error) {
		t.Fatal("a check started after the deadline")
		return nil, nil
	})
	require.True(t, d.Blocked)
	require.Len(t, d.BlockedFindings, 1)
	require.Contains(t, d.BlockedFindings[0].Message, "timed out")
}

func TestStagedFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("private details: %w", errLimit), "Staged changes exceed the scan limits."},
		{errHistory, "Cannot read all staged changes."},
		{errors.New("private details"), "Cannot read all staged changes."},
		{context.Canceled, "Staged change inspection was canceled."},
		{context.DeadlineExceeded, "Staged change inspection timed out. Retry the check."},
	} {
		require.Equal(t, Finding{"incomplete", tc.want}, stagedFailure(t.Context(), tc.err))
	}
}

func TestHistoryDiagnosticsKeepSpecificGuidance(t *testing.T) {
	for _, err := range []error{errCommits, errRemoteRefs, errLimit, errInput, errHistory} {
		wrapped := fmt.Errorf("private details: %w", err)
		require.Equal(t, Finding{"incomplete", err.Error()}, historyFailure(t.Context(), wrapped))
	}
	require.Equal(t, Finding{"incomplete", errHistory.Error()}, historyFailure(t.Context(), errors.New("private details")))
}

func TestDependencyTimeoutStopsRemainingChecks(t *testing.T) {
	p := offPolicy()
	p.Packages = Block
	p.Secrets = Block
	builder := newDecisionBuilder(p, false)
	never := func(context.Context, []Change) ([]Finding, error) {
		t.Fatal("a check ran after a blocking result")
		return nil, nil
	}
	failed := func(context.Context, []Change) ([]Finding, error) {
		return []Finding{{"incomplete", "item unavailable"}}, fmt.Errorf("private details: %w", context.DeadlineExceeded)
	}
	builder.checkChanges(t.Context(), []Change{{Path: "notes.txt"}}, p, never, failed)
	d := builder.finish()
	require.True(t, d.Blocked)
	require.False(t, d.OverridableOnly)
	require.Equal(t, []Finding{{"incomplete", "Dependency and package inspection timed out. Retry the check."}, {"incomplete", "item unavailable"}}, d.BlockedFindings)
}
