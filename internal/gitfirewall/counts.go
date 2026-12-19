package gitfirewall

// RuleCounts returns the number of blocking and monitoring rules.
func (p Policy) RuleCounts() (blocking, monitoring int) {
	for _, mode := range p.modes() {
		switch mode.Effective() {
		case Block, BlockWithOverride:
			blocking++
		case Warn, Audit:
			monitoring++
		}
	}
	return blocking, monitoring
}

// RuleBreakdown returns counts for every enforcement tier.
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
