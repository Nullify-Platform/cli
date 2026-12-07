package permissions

import (
	"os"
	"path/filepath"
	"strings"
)

// maxShellSuggestions is the most commands one "don't ask again" option covers.
const maxShellSuggestions = 5

// evaluateShell decides a shell command. The caller holds e.mu.
func (e *engineImpl) evaluateShell(command string) Decision {
	a := analyzeShell(command)

	// Hard denials.
	words := a.pathArgs
	for _, line := range a.lines {
		words = append(words, line...)
	}
	for _, w := range words {
		if e.wordHardDenied(w) {
			return Decision{Behavior: Deny, Reason: reasonCommandDenied, Source: SourceNullify}
		}
	}

	if d, ok := e.matchShellRules(a, Deny); ok {
		return d
	}
	if e.current == ModePlan {
		return Decision{Behavior: Deny, Reason: planMessage, Source: SourceNullify}
	}
	if d, ok := e.matchShellRules(a, Ask); ok {
		return d
	}
	if !a.parsed {
		return Decision{Behavior: Ask, Reason: reasonUnparsed, Source: SourceNullify}
	}
	if !a.simple {
		return Decision{Behavior: Ask, Reason: reasonComplex, Source: SourceNullify}
	}

	var missing []shellCall
	var last Decision
	suspended := false
	for _, seg := range a.segments {
		d, ok, wasSuspended := e.allowSegment(seg.words)
		suspended = suspended || wasSuspended
		if !ok {
			missing = append(missing, seg)
			continue
		}
		last = d
	}
	if len(missing) == 0 {
		return last
	}
	reason := reasonCommand
	if suspended {
		reason = reasonSuspended
	}
	return Decision{Behavior: Ask, Reason: reason, Source: SourceNullify, Suggestions: e.shellSuggestions(missing)}
}

// matchShellRules looks for a deny or ask rule that matches any command in the program.
func (e *engineImpl) matchShellRules(a shellAnalysis, b Behavior) (Decision, bool) {
	var forms []string
	for _, c := range a.calls {
		forms = append(forms, denyForms(c.words)...)
	}
	for _, line := range a.lines {
		for k := 1; k <= len(line); k++ {
			forms = append(forms, denyForms(line[:k])...)
		}
	}
	for _, src := range sourceOrder {
		rs := e.sets[src]
		list := rs.deny
		if b == Ask {
			list = rs.ask
		}
		for _, c := range list {
			if c.rule.Tool != ToolBash {
				continue
			}
			for _, f := range forms {
				if c.rule.Specifier == "" || c.bash.matchString(f) {
					r := c.rule
					return Decision{Behavior: b, Reason: ruleReason(b, r), Rule: &r, Source: src}, true
				}
			}
		}
	}
	return Decision{}, false
}

// allowSegment looks for an allow rule that matches one command. Opaque commands and denied options never match.
// Every word that a wildcard matched and that looks like a path must stay inside the project. suspended reports
// that a rule matched but is suspended for this turn.
func (e *engineImpl) allowSegment(words []string) (Decision, bool, bool) {
	if isOpaque(words) || hasDeniedFlag(words) {
		return Decision{}, false, false
	}
	suspended := false
	for _, src := range sourceOrder {
		for _, c := range e.sets[src].allow {
			if c.rule.Tool != ToolBash || !e.patternAllows(c, words) {
				continue
			}
			if e.editAutoApproved && !gitWildcards[c.rule.Specifier] {
				suspended = true
				continue
			}
			r := c.rule
			return Decision{Behavior: Allow, Reason: ruleReason(Allow, r), Rule: &r, Source: src}, true, false
		}
	}
	return Decision{}, false, suspended
}

func (e *engineImpl) patternAllows(c compiledRule, words []string) bool {
	var wild []int
	if c.rule.Specifier == "" {
		wild = indexRange(0, len(words))
	} else {
		var ok bool
		if wild, ok = c.bash.matchWords(words); !ok {
			return false
		}
	}
	for _, i := range wild {
		if !e.wildcardWordOK(words[i]) {
			return false
		}
	}
	return true
}

// shellSuggestions offers one "don't ask again" option that covers every command that is not allowed yet.
func (e *engineImpl) shellSuggestions(missing []shellCall) []Suggestion {
	if len(missing) > maxShellSuggestions {
		return nil
	}
	var rules []Rule
	var specs []string
	runsCode := false
	seen := map[string]bool{}
	for _, seg := range missing {
		if isOpaque(seg.words) || hasDeniedFlag(seg.words) {
			return nil
		}
		spec := ""
		if wildcard, rc, ok := curatedWildcard(seg.words); ok && e.specAllows(wildcard, seg.words) {
			spec = wildcard
			runsCode = runsCode || rc
		} else if exact := exactSpec(seg.words); e.specAllows(exact, seg.words) {
			spec = exact
		} else {
			return nil
		}
		if seen[spec] {
			continue
		}
		seen[spec] = true
		specs = append(specs, spec)
		rules = append(rules, Rule{Tool: ToolBash, Specifier: spec})
	}
	return []Suggestion{{
		Label:    "Yes, and don't ask again for: " + strings.Join(specs, ", "),
		Rules:    rules,
		Scope:    ScopeLocal,
		RunsCode: runsCode,
	}}
}

func (e *engineImpl) specAllows(spec string, words []string) bool {
	p, err := compileBashPattern(spec)
	if err != nil {
		return false
	}
	return e.patternAllows(compiledRule{rule: Rule{Tool: ToolBash, Specifier: spec}, bash: p}, words)
}

// pathCandidates returns the parts of a word that may name a path: the word and the value after each "=", with the
// option names removed. ok is false for an option word that holds a path in a form that cannot be split, such as
// -o/tmp/x.
func pathCandidates(w string) ([]string, bool) {
	if strings.HasPrefix(w, "-") {
		_, v, ok := strings.Cut(w, "=")
		if !ok {
			return nil, !strings.ContainsAny(w, `/\`)
		}
		return pathCandidates(v)
	}
	_, v, ok := strings.Cut(w, "=")
	if !ok {
		return []string{w}, true
	}
	rest, ok := pathCandidates(v)
	if !ok {
		return nil, false
	}
	return append([]string{w}, rest...), true
}

// looksLikePath reports whether a command word may name a file.
func (e *engineImpl) looksLikePath(v string) bool {
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, `/\`) || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~") {
		return true
	}
	_, err := os.Lstat(filepath.Join(e.opts.Cwd, v))
	return err == nil
}

// wordPath returns the absolute path that a command word names, and the same path with links resolved.
func (e *engineImpl) wordPath(v string) (string, string) {
	switch {
	case v == "~" || v == "$HOME" || v == "${HOME}":
		v = e.opts.Home
	case strings.HasPrefix(v, "~/"):
		v = filepath.Join(e.opts.Home, v[2:])
	case strings.HasPrefix(v, "$HOME/"):
		v = filepath.Join(e.opts.Home, v[len("$HOME/"):])
	case strings.HasPrefix(v, "${HOME}/"):
		v = filepath.Join(e.opts.Home, v[len("${HOME}/"):])
	}
	if !filepath.IsAbs(v) {
		v = filepath.Join(e.opts.Cwd, v)
	}
	lexical := foldString(slashClean(v), e.fold)
	resolved, err := ResolvePath(v)
	if err != nil {
		return lexical, ""
	}
	return lexical, foldString(slashClean(resolved), e.fold)
}

// wildcardWordOK reports whether a word that a wildcard matched is safe to allow without asking.
func (e *engineImpl) wildcardWordOK(w string) bool {
	candidates, ok := pathCandidates(w)
	if !ok {
		return false
	}
	for _, v := range candidates {
		if !e.looksLikePath(v) {
			continue
		}
		lexical, resolved := e.wordPath(v)
		if resolved == "" {
			return false
		}
		for _, p := range []string{lexical, resolved} {
			if !e.guards.insideRoot(p) || e.guards.hardDenied(p, true) || e.guards.isProtected(p) ||
				e.guards.isSensitive(p) {
				return false
			}
		}
	}
	return true
}

// wordHardDenied reports whether a command word names a credential store or Nullify's own folder. A bare name counts
// when a file of that name exists, because it can be a link to a store.
func (e *engineImpl) wordHardDenied(w string) bool {
	candidates, _ := pathCandidates(w)
	candidates = append(candidates, w)
	for _, c := range candidates {
		if v, ok := strings.CutPrefix(c, "@"); ok {
			candidates = append(candidates, v)
		}
	}
	for _, v := range candidates {
		if !e.looksLikePath(v) && !strings.HasPrefix(v, "$HOME") && !strings.HasPrefix(v, "${HOME}") {
			continue
		}
		lexical, resolved := e.wordPath(v)
		if e.guards.hardDenied(lexical, false) || (resolved != "" && e.guards.hardDenied(resolved, false)) {
			return true
		}
	}
	return false
}
