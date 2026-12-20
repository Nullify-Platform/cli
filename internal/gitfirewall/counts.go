package gitfirewall

// RuleBreakdown returns counts for every canonical enforcement tier.
func (p Policy) RuleBreakdown() (block, blockWithOverride, warn, audit, off int) {
	for _, mode := range p.modes() {
		switch mode.Effective() {
		case Block:
			block++
		case BlockWithOverride:
			blockWithOverride++
		case Warn:
			warn++
		case Audit:
			audit++
		default:
			off++
		}
	}
	return block, blockWithOverride, warn, audit, off
}

// HasActiveRules reports whether at least one rule in p is enabled in any tier.
func (p Policy) HasActiveRules() bool {
	block, blockOverride, warn, audit, _ := p.RuleBreakdown()
	return block+blockOverride+warn+audit > 0
}
