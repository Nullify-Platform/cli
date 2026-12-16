package gitfirewall

// RuleCounts returns the number of blocking and monitoring rules.
func (p Policy) RuleCounts() (blocking, monitoring int) {
	for _, mode := range p.modes() {
		switch mode {
		case Block:
			blocking++
		case Monitor:
			monitoring++
		}
	}
	return blocking, monitoring
}
