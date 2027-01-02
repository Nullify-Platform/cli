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
	if len(patterns) == 0 {
		return protected(ref)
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
		"codeVulns", "dependencies", "packages", "automation":
		return true
	default:
		return false
	}
}

type decisionBuilder struct {
	modes            map[string]Mode
	incompleteMode   Mode
	warnIncomplete   bool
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
		warnIncomplete: p.warnIncomplete,
		approval:       approval,
	}
}

func (b *decisionBuilder) ruleOverridable(rule string) bool {
	switch canonicalRuleName(rule) {
	case "secrets", "integrity", "incomplete":
		return false
	default:
		return true
	}
}

func modeRank(m Mode) int {
	switch m.Effective() {
	case Audit:
		return 1
	case Warn:
		return 2
	case BlockWithOverride:
		return 3
	case Block:
		return 4
	default:
		return 0
	}
}

func strictestBlockingMode(modes ...Mode) Mode {
	out := Off
	for _, m := range modes {
		switch m.Effective() {
		case Block:
			return Block
		case BlockWithOverride:
			out = BlockWithOverride
		}
	}
	return out
}

func (b *decisionBuilder) add(f Finding, fallback Mode) {
	if f.Rule == referenceAudit {
		f.Rule = "secrets"
		b.result.AuditFindings = append(b.result.AuditFindings, f)
		return
	}
	if f.Rule == possibleSecret {
		f.Rule = "secrets"
		b.result.Findings = append(b.result.Findings, f)
		b.result.WarnFindings = append(b.result.WarnFindings, f)
		return
	}
	mandatory := f.Rule == mandatoryPackageBlock
	if mandatory {
		f.Rule = "packages"
	}
	f.Rule = canonicalRuleName(f.Rule)
	mode, ok := b.modes[f.Rule]
	if !ok {
		f = Finding{"incomplete", "A check returned an unsupported rule."}
		mode = b.incompleteMode
	}
	eff := mode.Effective()
	if mandatory {
		eff = Block
	}
	if f.Rule == "incomplete" {
		if b.approval {
			eff = Block
		} else if b.warnIncomplete {
			eff = Warn
		} else if fb := fallback.Effective(); modeRank(fb) > modeRank(eff) {
			eff = fb
		}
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
		if b.approval && !mandatory && approvableRule(f.Rule) {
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
		if eff == BlockWithOverride && b.ruleOverridable(f.Rule) {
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
	if p.Destination.Enabled() && repo == "" {
		b.add(Finding{"destination", unreadAddress(repo)}, Off)
	} else if p.Destination.Enabled() && !approved(repo, p.Owners) {
		b.add(Finding{"destination", "The push destination is outside the approved repository owners."}, Off)
	}
	hasTip := false
	for _, u := range updates {
		if !u.Delete() {
			hasTip = true
		}
		if protectedWithPatterns(u.Ref, p.ProtectedRefPatterns) {
			b.add(Finding{"protectedRefs", "The push changes a protected branch or tag."}, Off)
		}
	}
	if b.hasHardBlock || !hasTip {
		return b.finish()
	}
	deps := p.Dependencies.Enabled() || p.Packages.Enabled() || p.Integrity.Enabled()
	if !deps && !p.Secrets.Enabled() && !p.CodeVulns.Enabled() && !p.Signatures.Enabled() && !p.Author.Enabled() && !p.Committer.Enabled() && !p.Automation.Enabled() {
		return b.finish()
	}

	requireDeps := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity)
	requireHistory := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity, p.Secrets, p.CodeVulns, p.Signatures, p.Author, p.Committer, p.Automation)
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
	run := func(check Check, fallback Mode, message string) {
		if b.hasHardBlock || len(changes) == 0 {
			return
		}
		if check == nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, fallback)
			return
		}
		found, err := check(ctx, changes)
		for _, f := range found {
			b.add(f, fallback)
		}
		if err != nil || ctx.Err() != nil {
			b.add(Finding{"incomplete", message}, fallback)
		}
	}
	if deps {
		run(dependencies, requireDeps, "Dependency or package checks did not complete.")
	}
	if p.CodeVulns.Enabled() {
		run(CodeVulnCheck(p), strictestBlockingMode(p.CodeVulns), "Static security checks did not complete.")
	}
	if p.Secrets.Enabled() {
		run(secrets, strictestBlockingMode(p.Secrets), "Secret detection or triage did not complete.")
	}
	return b.finish()
}
