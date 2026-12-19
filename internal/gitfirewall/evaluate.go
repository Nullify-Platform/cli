package gitfirewall

import (
	"context"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/nullify-platform/cli/internal/gitsafe"
)

// Decision contains the enforced, overridable, warned, and audited findings for a check.
type Decision struct {
	Blocked          bool
	Findings         []Finding
	AuditFindings    []Finding
	WarnFindings     []Finding
	BlockedFindings  []Finding
	OverridableOnly  bool
	BlockedRules     []string
	OverridableRules []string
	approvalRules    []string
}

// ApprovalRules returns the rules eligible for a peer approval request on this decision.
func (d Decision) ApprovalRules() []string {
	return slices.Clone(d.approvalRules)
}

// Evaluate checks all outgoing commits and reports incomplete checks separately.
func (p Policy) Evaluate(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check) Decision {
	return p.evaluate(ctx, dir, repo, updates, secrets, dependencies, false, false)
}

// EvaluateForApproval runs all remaining checks before an exception approval can be requested or used.
func (p Policy) EvaluateForApproval(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check) Decision {
	return p.evaluate(ctx, dir, repo, updates, secrets, dependencies, true, false)
}

func protected(ref string) bool {
	return ref == "refs/heads/main" || ref == "refs/heads/master" || strings.HasPrefix(ref, "refs/heads/release/") || strings.HasPrefix(ref, "refs/tags/")
}

func protectedWithPatterns(ref string, patterns []string) bool {
	if protected(ref) {
		return true
	}
	branch := strings.TrimPrefix(ref, "refs/heads/")
	tag := strings.TrimPrefix(ref, "refs/tags/")
	for _, pat := range patterns {
		if matched, err := doublestar.Match(pat, ref); err == nil && matched {
			return true
		}
		if branch != ref {
			if matched, err := doublestar.Match(pat, branch); err == nil && matched {
				return true
			}
		}
		if tag != ref {
			if matched, err := doublestar.Match(pat, tag); err == nil && matched {
				return true
			}
		}
	}
	return false
}

func approvableRule(rule string) bool {
	switch canonicalRuleName(rule) {
	case "destination", "signatures", "author", "committer", "protectedRefs",
		"secrets", "codeVulns", "dependencies", "packages", "integrity", "automation":
		return true
	default:
		return false
	}
}

type decisionBuilder struct {
	modes            map[string]Mode
	incompleteMode   Mode
	approval         bool
	result           Decision
	deferred         []string
	hasHardBlock     bool
	blockedRules     []string
	overridableRules []string
}

func newDecisionBuilder(p Policy, approval bool) *decisionBuilder {
	return &decisionBuilder{
		modes:          p.modes(),
		incompleteMode: p.Incomplete,
		approval:       approval,
	}
}

func (b *decisionBuilder) add(f Finding, required bool) {
	f.Rule = canonicalRuleName(f.Rule)
	mode, ok := b.modes[f.Rule]
	if !ok {
		f = Finding{"incomplete", "A check returned an unsupported rule."}
		mode = b.incompleteMode
	}
	eff := mode.Effective()
	if f.Rule == "incomplete" && (required || b.approval) {
		eff = Block
	}
	switch eff {
	case Off:
		return
	case Audit:
		b.result.AuditFindings = append(b.result.AuditFindings, f)
		return
	case Warn:
		b.result.Findings = append(b.result.Findings, f)
		b.result.WarnFindings = append(b.result.WarnFindings, f)
		return
	case BlockWithOverride, Block:
		if b.approval && approvableRule(f.Rule) {
			if !slices.Contains(b.deferred, f.Rule) {
				b.deferred = append(b.deferred, f.Rule)
			}
			b.result.Findings = append(b.result.Findings, f)
			return
		}
		b.result.Blocked = true
		b.result.Findings = append(b.result.Findings, f)
		b.result.BlockedFindings = append(b.result.BlockedFindings, f)
		if !slices.Contains(b.blockedRules, f.Rule) {
			b.blockedRules = append(b.blockedRules, f.Rule)
		}
		if eff == BlockWithOverride {
			if !slices.Contains(b.overridableRules, f.Rule) {
				b.overridableRules = append(b.overridableRules, f.Rule)
			}
		} else {
			b.hasHardBlock = true
		}
	}
}

func (b *decisionBuilder) finish() Decision {
	slices.Sort(b.blockedRules)
	slices.Sort(b.overridableRules)
	b.result.BlockedRules = b.blockedRules
	b.result.OverridableRules = b.overridableRules
	b.result.OverridableOnly = b.result.Blocked && !b.hasHardBlock && len(b.overridableRules) > 0
	if !b.result.Blocked && len(b.deferred) > 0 {
		slices.Sort(b.deferred)
		b.result.approvalRules = b.deferred
		b.result.Blocked = true
	}
	return b.result
}

func (p Policy) evaluate(ctx context.Context, dir, repo string, updates []Update, secrets, dependencies Check, approval, receive bool) Decision {
	b := newDecisionBuilder(p, approval)
	if p.Destination.Enabled() && !approved(repo, p.Owners) {
		b.add(Finding{"destination", "The push destination is outside the approved repository owners."}, false)
	}
	hasTip := false
	for _, u := range updates {
		if !u.Delete() {
			hasTip = true
		}
		if protectedWithPatterns(u.Ref, p.ProtectedRefPatterns) {
			b.add(Finding{"protectedRefs", "The push changes a protected branch or tag."}, false)
		}
	}
	if b.hasHardBlock || !hasTip {
		return b.finish()
	}
	deps := p.Dependencies.Enabled() || p.Packages.Enabled() || p.Integrity.Enabled()
	if !deps && !p.Secrets.Enabled() && !p.CodeVulns.Enabled() && !p.Signatures.Enabled() && !p.Author.Enabled() && !p.Committer.Enabled() && !p.Automation.Enabled() {
		return b.finish()
	}

	requireDeps := p.Dependencies.Blocking() || p.Packages.Blocking() || p.Integrity.Blocking()
	requireHistory := requireDeps || p.Secrets.Blocking() || p.CodeVulns.Blocking() || p.Signatures.Blocking() || p.Author.Blocking() || p.Committer.Blocking() || p.Automation.Blocking()
	opts, err := gitsafe.OptionsWithGit(ctx, dir, gitExecutable(ctx))
	if err != nil {
		b.add(Finding{"incomplete", "Cannot safely inspect this Git repository."}, requireHistory)
		return b.finish()
	}
	r := repository{dir: dir, opts: opts, receive: receive}
	findings, changes, err := r.inspect(ctx, p, updates)
	for _, f := range findings {
		b.add(f, requireHistory)
	}
	if err != nil {
		b.add(Finding{"incomplete", err.Error()}, requireHistory)
		return b.finish()
	}
	run := func(check Check, required bool, message string) {
		if b.hasHardBlock || len(changes) == 0 {
			return
		}
		if check == nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, required)
			return
		}
		found, err := check(ctx, changes)
		for _, f := range found {
			b.add(f, required)
		}
		if err != nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, required)
		}
	}
	if deps {
		run(dependencies, requireDeps, "Dependency or package checks did not complete.")
	}
	if p.CodeVulns.Enabled() {
		run(CodeVulnCheck(p), p.CodeVulns.Blocking(), "Static security checks did not complete.")
	}
	if p.Secrets.Enabled() {
		run(secrets, p.Secrets.Blocking(), "Secret detection or triage did not complete.")
	}
	return b.finish()
}
