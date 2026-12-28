package pkgpolicy

import (
	"fmt"
	"regexp"
	"strings"
)

// EnforcementTier controls how Package Firewall v2 verdicts are enforced in the CLI.
type EnforcementTier string

const (
	TierAudit             EnforcementTier = "audit"
	TierWarn              EnforcementTier = "warn"
	TierBlockWithOverride EnforcementTier = "block_with_override"
	TierHardBlock         EnforcementTier = "hard_block"
)

// ParseEnforcementTier parses a canonical package firewall enforcement tier string.
func ParseEnforcementTier(s string) (EnforcementTier, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "hard_block":
		return TierHardBlock, true
	case "audit":
		return TierAudit, true
	case "warn":
		return TierWarn, true
	case "block_with_override":
		return TierBlockWithOverride, true
	default:
		return "", false
	}
}

// Normalized returns the canonical tier, defaulting unknown/empty values to TierHardBlock.
func (t EnforcementTier) Normalized() EnforcementTier {
	parsed, ok := ParseEnforcementTier(string(t))
	if !ok {
		return TierHardBlock
	}
	return parsed
}

// MandatoryBlockRule reports whether a package decision must block in every enforcement tier.
func MandatoryBlockRule(rule string) bool {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "malware", "canary", "tenant_deny":
		return true
	default:
		return false
	}
}

// NonOverridableRule reports whether a package firewall rule cannot be bypassed with a break-glass override.
func NonOverridableRule(rule string) bool {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "reserved_name", "private_namespace", "cooldown_unknown":
		return true
	default:
		return MandatoryBlockRule(rule)
	}
}

// CanOverrideRule reports whether rule allows a developer break-glass override
// given the tenant's allowLicenseOverride setting.
func CanOverrideRule(rule string, allowLicenseOverride bool) bool {
	if NonOverridableRule(rule) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "license", "license_unknown":
		return allowLicenseOverride
	default:
		return true
	}
}

// CanOverride reports whether a blocked verdict allows a developer break-glass override under tier.
func (v Verdict) CanOverride(tier EnforcementTier, allowLicenseOverride bool) bool {
	if v.Status != StatusBlocked {
		return false
	}
	if v.EnforcementTier != "" {
		allowLicenseOverride = v.Overridable
	}
	if !CanOverrideRule(v.Rule, allowLicenseOverride) {
		return false
	}
	eff := effectiveVerdictTier(v, tier)
	return eff == TierBlockWithOverride
}

func effectiveVerdictTier(v Verdict, policyTier EnforcementTier) EnforcementTier {
	if MandatoryBlockRule(v.Rule) {
		return TierHardBlock
	}
	if v.EnforcementTier != "" {
		return v.EnforcementTier.Normalized()
	}
	if policyTier != "" {
		return policyTier.Normalized()
	}
	switch strings.ToLower(v.Action) {
	case "audit":
		return TierAudit
	case "warn":
		return TierWarn
	case "block_with_override":
		return TierBlockWithOverride
	default:
		return TierHardBlock
	}
}

// TierEvaluation summarizes how a Report behaves under a Package Firewall v2 enforcement tier.
type TierEvaluation struct {
	Tier        EnforcementTier
	Allow       bool
	Silent      bool
	Audited     []Verdict
	Warned      []Verdict
	Blocked     []Verdict
	HardBlocked []Verdict
	Overridable bool
}

// EvaluateTier evaluates all verdicts in r under the given enforcement tier and
// license override policy.
func (r Report) EvaluateTier(tier EnforcementTier, allowLicenseOverride bool) TierEvaluation {
	eval := TierEvaluation{
		Tier:  tier.Normalized(),
		Allow: true,
	}
	if tier == "" {
		eval.Tier = ""
	}
	for _, v := range r.Verdicts {
		if r.DenyUnchecked && v.Status != StatusBlocked && v.Status != StatusAllowed {
			eval.Allow = false
			eval.Blocked = append(eval.Blocked, v)
			eval.HardBlocked = append(eval.HardBlocked, v)
			continue
		}
		if v.Status != StatusBlocked {
			if v.Status == StatusUnchecked || v.Status == StatusUnverified {
				eff := effectiveVerdictTier(v, tier)
				if eff == TierAudit {
					eval.Audited = append(eval.Audited, v)
				} else {
					eval.Warned = append(eval.Warned, v)
				}
			}
			continue
		}
		eff := effectiveVerdictTier(v, tier)
		if eval.Tier == "" || eff == TierHardBlock {
			eval.Tier = eff
		}
		switch eff {
		case TierAudit:
			eval.Audited = append(eval.Audited, v)
		case TierWarn:
			eval.Warned = append(eval.Warned, v)
		case TierBlockWithOverride:
			eval.Allow = false
			eval.Blocked = append(eval.Blocked, v)
			if !v.CanOverride(eff, allowLicenseOverride) {
				eval.HardBlocked = append(eval.HardBlocked, v)
			}
		default:
			eval.Allow = false
			eval.Blocked = append(eval.Blocked, v)
			eval.HardBlocked = append(eval.HardBlocked, v)
		}
	}
	if eval.Tier == "" {
		eval.Tier = TierHardBlock
	}
	eval.Silent = eval.Allow && len(eval.Audited) > 0 && len(eval.Warned) == 0
	eval.Overridable = !eval.Allow && len(eval.Blocked) > 0 && len(eval.HardBlocked) == 0
	return eval
}

// PackageCoordinate formats a package as <ecosystem>:<name>[@<version>].
func PackageCoordinate(p Package) string {
	coord := fmt.Sprintf("%s:%s", p.Ecosystem, p.Name)
	if p.Version != "" {
		coord += "@" + p.Version
	} else if p.Spec != "" {
		coord += "@" + p.Spec
	}
	return coord
}

var simpleInstallArg = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._/@+-]*$`)

// OverrideCommandHint omits flags and custom arguments from the retry message.
func OverrideCommandHint(args []string) string {
	const prefix = `nullify packages run --override-reason "<reason>" --`
	if len(args) == 3 && (args[1] == "install" || args[1] == "add") &&
		simpleInstallArg.MatchString(args[0]) && simpleInstallArg.MatchString(args[2]) {
		return prefix + " " + strings.Join(args, " ")
	}
	return prefix + " <original package manager command>"
}

// ExceptionRequestHint formats the exact CLI command to request a package firewall exception.
func ExceptionRequestHint(p Package) string {
	return fmt.Sprintf(`nullify packages request %s --reason "<reason>"`, PackageCoordinate(p))
}
