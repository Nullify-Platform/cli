package gitfirewall

import (
	"context"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/gitsafe"
)

// Decision contains the enforced and monitored findings for every updated ref.
type Decision struct {
	Blocked       bool
	Findings      []Finding
	approvalRules []string
}

// Evaluate checks all outgoing commits and reports incomplete checks separately.
func (p Policy) Evaluate(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check) Decision {
	return p.evaluate(ctx, dir, repo, updates, secrets, dependencies, false, false)
}

// EvaluateForApproval runs all remaining checks before an identity exception can be used.
func (p Policy) EvaluateForApproval(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check) Decision {
	return p.evaluate(ctx, dir, repo, updates, secrets, dependencies, true, false)
}

func protected(ref string) bool {
	return ref == "refs/heads/main" || ref == "refs/heads/master" || strings.HasPrefix(ref, "refs/heads/release/") || strings.HasPrefix(ref, "refs/tags/")
}

func (p Policy) evaluate(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check, approval, receive bool) Decision {
	var result Decision
	var deferred []string
	modes := p.modes()
	add := func(f Finding, required bool) {
		mode, ok := modes[f.Rule]
		if !ok {
			f = Finding{"incomplete", "A check returned an unsupported rule."}
			mode = p.Incomplete
		}
		if f.Rule == "incomplete" && (required || approval) {
			mode = Block
		}
		if mode != Monitor && mode != Block {
			return
		}
		if approval && mode == Block && (f.Rule == "author" || f.Rule == "committer") {
			if !slices.Contains(deferred, f.Rule) {
				deferred = append(deferred, f.Rule)
			}
			mode = Monitor
		}
		result.Blocked = result.Blocked || mode == Block
		result.Findings = append(result.Findings, f)
	}
	if p.Destination != Off && !approved(repo, p.Owners) {
		add(Finding{"destination", "The push destination is outside the approved repository owners."}, false)
	}
	hasTip := false
	for _, u := range updates {
		if !u.Delete() {
			hasTip = true
		}
		if protected(u.Ref) {
			add(Finding{"protectedRefs", "The push changes a protected branch or tag."}, false)
		}
	}
	if result.Blocked || !hasTip {
		return result
	}
	deps := p.Dependencies != Off || p.Packages != Off || p.Integrity != Off
	if !deps && p.Secrets == Off && p.Signatures == Off && p.Author == Off && p.Committer == Off && p.Automation == Off {
		return result
	}

	requireDeps := p.Dependencies == Block || p.Packages == Block || p.Integrity == Block
	requireHistory := requireDeps || p.Secrets == Block || p.Signatures == Block || p.Author == Block || p.Committer == Block || p.Automation == Block
	opts, err := gitsafe.OptionsWithGit(ctx, dir, gitExecutable(ctx))
	if err != nil {
		add(Finding{"incomplete", "Cannot safely inspect this Git repository."}, requireHistory)
		return result
	}
	r := repository{dir: dir, opts: opts, receive: receive}
	findings, changes, err := r.inspect(ctx, p, updates)
	for _, f := range findings {
		add(f, requireHistory)
	}
	if err != nil {
		add(Finding{"incomplete", err.Error()}, requireHistory)
		return result
	}
	run := func(check Check, required bool, message string) {
		if result.Blocked || len(changes) == 0 {
			return
		}
		if check == nil || ctx.Err() != nil {
			add(Finding{"incomplete", message}, required)
			return
		}
		found, err := check(ctx, changes)
		for _, f := range found {
			add(f, required)
		}
		if err != nil || ctx.Err() != nil {
			add(Finding{"incomplete", message}, required)
		}
	}
	if deps {
		run(dependencies, requireDeps, "Dependency or package checks did not complete.")
	}
	if p.Secrets != Off {
		run(secrets, p.Secrets == Block, "Secret detection or triage did not complete.")
	}
	if !result.Blocked && len(deferred) > 0 {
		slices.Sort(deferred)
		result.approvalRules = deferred
		result.Blocked = true
	}
	return result
}
