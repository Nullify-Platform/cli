package gitfirewall

import (
	"context"
	"errors"
	"slices"
)

func (b *decisionBuilder) checkChanges(ctx context.Context, changes []Change, p Policy, secrets, dependencies Check) {
	if p.Dependencies.Enabled() || p.Packages.Enabled() || p.Integrity.Enabled() {
		fallback := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity)
		b.runCheck(ctx, changes, dependencies, fallback, "Dependency and package inspection")
	}
	if p.CodeVulns.Enabled() {
		b.runCheck(ctx, changes, CodeVulnCheck(p), strictestBlockingMode(p.CodeVulns), "Static security inspection")
	}
	if p.Secrets.Enabled() {
		b.runCheck(ctx, changes, secrets, strictestBlockingMode(p.Secrets), "Secret detection or triage")
	}
}

func (b *decisionBuilder) runCheck(ctx context.Context, changes []Change, check Check, fallback Mode, name string) {
	if b.hasHardBlock || len(changes) == 0 {
		return
	}
	if check == nil || ctx.Err() != nil {
		b.add(incompleteCheck(ctx, nil, name, name+" is unavailable."), fallback)
		return
	}

	findings, err := check(ctx, changes)
	if err != nil || ctx.Err() != nil {
		failure := incompleteCheck(ctx, err, name, name+" did not complete.")
		triageStopped := ctx.Err() != nil && slices.Contains(findings, Finding{"incomplete", triageFailureMessage(ctx, err)})
		if !triageStopped && !slices.Contains(findings, failure) {
			b.add(failure, fallback)
		}
	}
	for _, f := range findings {
		b.add(f, fallback)
	}
}

func incompleteCheck(ctx context.Context, err error, name, fallback string) Finding {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return Finding{"incomplete", name + " timed out. Retry the check."}
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return Finding{"incomplete", name + " was canceled."}
	default:
		return Finding{"incomplete", fallback}
	}
}

func stagedFailure(ctx context.Context, err error) Finding {
	message := "Cannot read all staged changes."
	if errors.Is(err, errLimit) {
		message = "Staged changes exceed the scan limits."
	}
	return incompleteCheck(ctx, err, "Staged change inspection", message)
}

func historyFailure(ctx context.Context, err error) Finding {
	message := errHistory.Error()
	for _, known := range []error{errCommits, errRemoteRefs, errLimit, errInput} {
		if errors.Is(err, known) {
			message = known.Error()
			break
		}
	}
	return incompleteCheck(ctx, err, "Git history inspection", message)
}
