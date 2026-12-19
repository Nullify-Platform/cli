package gitfirewall

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/nullify-platform/cli/internal/gitsafe"
)

const defaultMaxFileSizeBytes int64 = 5 << 20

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
		"secrets", "codeVulns", "dependencies", "packages", "integrity", "automation",
		"forcePush", "largeFiles":
		return true
	default:
		return false
	}
}

type decisionBuilder struct {
	modes                  map[string]Mode
	incompleteMode         Mode
	allowSecretOverride    bool
	allowIntegrityOverride bool
	approval               bool
	result                 Decision
	deferred               []string
	hasHardBlock           bool
	blockedRules           []string
	overridableRules       []string
}

func newDecisionBuilder(p Policy, approval bool) *decisionBuilder {
	return &decisionBuilder{
		modes:                  p.modes(),
		incompleteMode:         p.Incomplete,
		allowSecretOverride:    p.AllowSecretOverride,
		allowIntegrityOverride: p.AllowIntegrityOverride,
		approval:               approval,
	}
}

func (b *decisionBuilder) ruleOverridable(rule string) bool {
	switch canonicalRuleName(rule) {
	case "secrets":
		return b.allowSecretOverride
	case "integrity":
		return b.allowIntegrityOverride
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
	f.Rule = canonicalRuleName(f.Rule)
	mode, ok := b.modes[f.Rule]
	if !ok {
		f = Finding{"incomplete", "A check returned an unsupported rule."}
		mode = b.incompleteMode
	}
	eff := mode.Effective()
	if f.Rule == "incomplete" {
		if b.approval {
			eff = Block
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
	if p.Destination.Enabled() && !approved(repo, p.Owners) {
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
	if !deps && !p.Secrets.Enabled() && !p.CodeVulns.Enabled() && !p.Signatures.Enabled() && !p.Author.Enabled() && !p.Committer.Enabled() && !p.Automation.Enabled() && !p.ForcePush.Enabled() && !p.LargeFiles.Enabled() {
		return b.finish()
	}

	requireDeps := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity)
	requireHistory := strictestBlockingMode(p.Dependencies, p.Packages, p.Integrity, p.Secrets, p.CodeVulns, p.Signatures, p.Author, p.Committer, p.Automation, p.ForcePush, p.LargeFiles)
	opts, err := gitsafe.OptionsWithGit(ctx, dir, gitExecutable(ctx))
	if err != nil {
		b.add(Finding{"incomplete", "Cannot safely inspect this Git repository."}, requireHistory)
		return b.finish()
	}
	r := repository{dir: dir, opts: opts, receive: receive}
	if p.ForcePush.Enabled() {
		for _, u := range updates {
			if u.Delete() || u.Create() {
				continue
			}
			ff, ffErr := r.isFastForward(ctx, u.Old, u.New)
			if ffErr != nil {
				b.add(Finding{"incomplete", "Cannot verify whether push is a fast-forward update."}, strictestBlockingMode(p.ForcePush))
				continue
			}
			if !ff {
				b.add(Finding{"forcePush", fmt.Sprintf("Non-fast-forward (force) push detected on %s.", u.Ref)}, Off)
			}
		}
		if b.hasHardBlock {
			return b.finish()
		}
	}
	needInspect := deps || p.Secrets.Enabled() || p.CodeVulns.Enabled() || p.Signatures.Enabled() || p.Author.Enabled() || p.Committer.Enabled() || p.Automation.Enabled() || p.LargeFiles.Enabled()
	if !needInspect {
		return b.finish()
	}
	findings, changes, err := r.inspect(ctx, p, updates)
	for _, f := range findings {
		b.add(f, requireHistory)
	}
	if err != nil {
		b.add(Finding{"incomplete", err.Error()}, requireHistory)
		return b.finish()
	}
	if p.LargeFiles.Enabled() {
		for _, f := range checkLargeAndBinaryFiles(changes, p.MaxFileSizeBytes) {
			b.add(f, Off)
		}
		if b.hasHardBlock {
			return b.finish()
		}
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

func isBinaryBlob(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data[:min(len(data), 8192)]
	return bytes.IndexByte(sample, 0) >= 0
}

func checkLargeAndBinaryFiles(changes []Change, maxFileSize int64) []Finding {
	limit := maxFileSize
	if limit <= 0 {
		limit = defaultMaxFileSizeBytes
	}
	var findings []Finding
	for _, c := range changes {
		if c.NewOID == "" || c.Path == "COMMIT_EDITMSG" || c.Path == "TAG_EDITMSG" {
			continue
		}
		if int64(len(c.After)) > limit {
			findings = append(findings, Finding{
				Rule:    "largeFiles",
				Message: fmt.Sprintf("File %s exceeds maximum allowed size (%d bytes > %d bytes).", c.Path, len(c.After), limit),
			})
			continue
		}
		if isBinaryBlob(c.After) {
			findings = append(findings, Finding{
				Rule:    "largeFiles",
				Message: fmt.Sprintf("Binary file detected: %s.", c.Path),
			})
		}
	}
	return findings
}
