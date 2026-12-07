package permissions

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

const (
	// maxShellSuggestions is the most commands one "don't ask again" option covers.
	maxShellSuggestions = 5
	// maxShellDirs is the most folders that the cd calls of one command can lead to.
	maxShellDirs = 16
	// maxPatternMatches is the most paths that one glob or brace word expands to for the checks.
	maxPatternMatches = 1000
	// maxPatternEntries is the most folder entries that the expansion of one word reads.
	maxPatternEntries = 10000
	// maxLinkScanEntries is the most folder entries that the search for links out of the project reads.
	maxLinkScanEntries = 200000
)

var (
	// errPatternTooLarge is returned for a word that expands to more paths than the checks examine.
	errPatternTooLarge = errors.New("the word expands to too many paths")
	// errLinkOut stops the search for links when it finds a link out of the project.
	errLinkOut = errors.New("a symbolic link leads out of the project")
)

// evaluateShell decides a shell command. The caller holds e.mu.
func (e *engineImpl) evaluateShell(command string) Decision {
	a := analyzeShell(command)
	dirs, dirsKnown := e.shellDirs(a.cdTargets)

	if e.shellHardDenied(a, dirs) {
		return Decision{Behavior: Deny, Reason: reasonCommandDenied, Source: SourceNullify}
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
	if !a.simple || !dirsKnown {
		return Decision{Behavior: Ask, Reason: reasonComplex, Source: SourceNullify}
	}

	var missing []shellCall
	var last Decision
	suspended := false
	for _, seg := range a.segments {
		d, ok, wasSuspended := e.allowSegment(seg.words, dirs)
		suspended = suspended || wasSuspended
		if !ok {
			missing = append(missing, seg)
			continue
		}
		last = d
	}
	if len(missing) == 0 {
		if e.walksIntoLinkOut(a.segments, dirs) {
			return Decision{Behavior: Ask, Reason: reasonLinkOut, Source: SourceNullify}
		}
		return last
	}
	reason := reasonCommand
	if suspended {
		reason = reasonSuspended
	}
	return Decision{Behavior: Ask, Reason: reason, Source: SourceNullify, Suggestions: e.shellSuggestions(missing, dirs)}
}

// shellHardDenied reports whether a word of the command names a credential store or Nullify's own folder, relative
// to any folder the command can be in. Glob and brace words count when any path they expand to is denied.
func (e *engineImpl) shellHardDenied(a shellAnalysis, dirs []string) bool {
	words := a.pathArgs
	for _, line := range a.lines {
		words = append(words, line...)
	}
	for _, dir := range dirs {
		for _, w := range words {
			if e.wordHardDenied(dir, w) {
				return true
			}
		}
		for _, p := range a.patterns {
			matches, _ := e.expandWord(dir, p)
			for _, m := range matches {
				if e.wordHardDenied(dir, m) {
					return true
				}
			}
		}
	}
	return false
}

// shellDirs returns the folders that the words of a command can be relative to: the working folder, and each folder
// that its cd calls can lead to. known is false when the folders cannot all be found.
func (e *engineImpl) shellDirs(targets []*syntax.Word) ([]string, bool) {
	dirs := []string{e.opts.Cwd}
	for _, target := range targets {
		var next []string
		for _, dir := range dirs {
			if target == nil {
				next = append(next, e.opts.Home)
				continue
			}
			matches, err := e.expandWord(dir, target)
			if err != nil {
				return dirs, false
			}
			for _, m := range matches {
				if !filepath.IsAbs(m) {
					m = filepath.Join(dir, m)
				}
				next = append(next, filepath.Clean(m))
			}
		}
		for _, d := range next {
			if !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
		if len(dirs) > maxShellDirs {
			return dirs[:maxShellDirs], false
		}
	}
	return dirs, true
}

// expandWord expands a word as the shell does in dir, with only HOME set: braces, tilde and globs. It returns at
// most maxPatternMatches fields, and errPatternTooLarge when there are more.
func (e *engineImpl) expandWord(dir string, w *syntax.Word) ([]string, error) {
	entries := 0
	cfg := &expand.Config{
		Env: expand.ListEnviron("HOME="+e.opts.Home, "PWD="+dir),
		ReadDir2: func(name string) ([]fs.DirEntry, error) {
			list, err := os.ReadDir(name)
			if entries += len(list); entries > maxPatternEntries {
				return nil, errPatternTooLarge
			}
			return list, err
		},
	}
	var out []string
	for field, err := range expand.FieldsSeq(cfg, w) {
		if err != nil {
			return out, err
		}
		if len(out) == maxPatternMatches {
			return out, errPatternTooLarge
		}
		out = append(out, field)
	}
	return out, nil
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
func (e *engineImpl) allowSegment(words, dirs []string) (Decision, bool, bool) {
	if isOpaque(words) || hasDeniedFlag(words) {
		return Decision{}, false, false
	}
	suspended := false
	for _, src := range sourceOrder {
		for _, c := range e.sets[src].allow {
			if c.rule.Tool != ToolBash || !e.patternAllows(c, words, dirs) {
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

func (e *engineImpl) patternAllows(c compiledRule, words, dirs []string) bool {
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
		if !e.wildcardWordOK(dirs, words[i]) {
			return false
		}
	}
	return true
}

// shellSuggestions offers one "don't ask again" option that covers every command that is not allowed yet.
func (e *engineImpl) shellSuggestions(missing []shellCall, dirs []string) []Suggestion {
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
		if wildcard, rc, ok := curatedWildcard(seg.words); ok && e.specAllows(wildcard, seg.words, dirs) {
			spec = wildcard
			runsCode = runsCode || rc
		} else if exact := exactSpec(seg.words); e.specAllows(exact, seg.words, dirs) {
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

func (e *engineImpl) specAllows(spec string, words, dirs []string) bool {
	p, err := compileBashPattern(spec)
	if err != nil {
		return false
	}
	return e.patternAllows(compiledRule{rule: Rule{Tool: ToolBash, Specifier: spec}, bash: p}, words, dirs)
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

// looksLikePath reports whether a command word may name a file in dir. After a cd, every word may.
func (e *engineImpl) looksLikePath(dir, v string) bool {
	if v == "" {
		return false
	}
	if dir != e.opts.Cwd || strings.ContainsAny(v, `/\`) || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~") {
		return true
	}
	_, err := os.Lstat(filepath.Join(dir, v))
	return err == nil
}

// wordPath returns the absolute path that a command word names in dir, and the same path with links resolved.
func (e *engineImpl) wordPath(dir, v string) (string, string) {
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
		v = filepath.Join(dir, v)
	}
	lexical := foldString(slashClean(v), e.fold)
	resolved, err := ResolvePath(v)
	if err != nil {
		return lexical, ""
	}
	return lexical, foldString(slashClean(resolved), e.fold)
}

// wildcardWordOK reports whether a word that a wildcard matched is safe to allow without asking in every folder that
// the command can be in.
func (e *engineImpl) wildcardWordOK(dirs []string, w string) bool {
	candidates, ok := pathCandidates(w)
	if !ok {
		return false
	}
	for _, dir := range dirs {
		for _, v := range candidates {
			if !e.looksLikePath(dir, v) {
				continue
			}
			lexical, resolved := e.wordPath(dir, v)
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
	}
	return true
}

// wordHardDenied reports whether a command word names a credential store or Nullify's own folder, relative to dir.
// A bare name counts when a file of that name exists, because it can be a link to a store.
func (e *engineImpl) wordHardDenied(dir, w string) bool {
	candidates, _ := pathCandidates(w)
	candidates = append(candidates, w)
	for _, c := range candidates {
		if v, ok := strings.CutPrefix(c, "@"); ok {
			candidates = append(candidates, v)
		}
	}
	for _, v := range candidates {
		if !e.looksLikePath(dir, v) && !strings.HasPrefix(v, "$HOME") && !strings.HasPrefix(v, "${HOME}") {
			continue
		}
		lexical, resolved := e.wordPath(dir, v)
		if e.guards.hardDenied(lexical, false) || (resolved != "" && e.guards.hardDenied(resolved, false)) {
			return true
		}
	}
	return false
}

// walksIntoLinkOut reports whether a call of the command can read folders recursively while a folder it can read
// holds a symbolic link out of the project. A program that reads folders can follow such a link without an option
// that a rule can see.
func (e *engineImpl) walksIntoLinkOut(segments []shellCall, dirs []string) bool {
	walks := false
	for _, seg := range segments {
		walks = walks || mayWalkFolders(seg.words)
	}
	if !walks {
		return false
	}

	folders := []string{e.opts.Root}
	for _, dir := range dirs {
		if !e.guards.insideRoot(foldString(slashClean(dir), e.fold)) {
			folders = append(folders, dir)
		}
	}
	entries := 0
	for _, folder := range folders {
		err := filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entries++; entries > maxLinkScanEntries {
				return errPatternTooLarge
			}
			if d.Type()&fs.ModeSymlink != 0 && e.linkOut(p) {
				return errLinkOut
			}
			return nil
		})
		if err != nil {
			return true
		}
	}
	return false
}

// linkOut reports whether the symbolic link at p leads to a credential store, or to a folder outside the project,
// which can hold a credential store or more links. A broken link leads nowhere.
func (e *engineImpl) linkOut(p string) bool {
	target, err := ResolvePath(p)
	if err != nil {
		return false
	}
	folded := foldString(slashClean(target), e.fold)
	if e.guards.insideRoot(folded) {
		return false
	}
	if e.guards.hardDenied(folded, false) {
		return true
	}
	info, err := os.Stat(target)
	return err == nil && info.IsDir()
}
