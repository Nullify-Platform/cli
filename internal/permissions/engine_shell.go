package permissions

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
)

// errPatternTooLarge is returned for a word that expands to more paths than the checks examine.
var errPatternTooLarge = errors.New("the word expands to too many paths")

// evaluateShell decides a shell command. For an allowed command, links is the search for symbolic links that the
// command still needs. The caller holds e.mu.
func (e *engineImpl) evaluateShell(command string) (d Decision, links *linkQuery) {
	a := analyzeShell(command)
	dirs, dirsKnown := e.shellDirs(a.cdTargets)

	paths := e.shellPaths(a, dirs)
	for _, p := range paths {
		if e.guards.hardDenied(p, false) {
			return Decision{Behavior: Deny, Reason: reasonCommandDenied, Source: SourceNullify}, nil
		}
	}

	if d, ok := e.matchShellRules(a, Deny); ok {
		return d, nil
	}
	if e.mode() == ModePlan {
		return Decision{Behavior: Deny, Reason: planMessage, Source: SourceNullify}, nil
	}
	if d, ok := e.matchShellRules(a, Ask); ok {
		return d, nil
	}
	if d, ok := e.matchPathRules(e.shellRulePaths(a, dirs), []ToolKind{ToolRead, ToolEdit}, Deny, false); ok {
		d.Behavior, d.Reason = Ask, reasonPathDenyRule+d.Rule.String()
		return d, nil
	}
	if !a.parsed {
		return Decision{Behavior: Ask, Reason: reasonUnparsed, Source: SourceNullify}, nil
	}
	if !a.simple || !dirsKnown {
		return Decision{Behavior: Ask, Reason: reasonComplex, Source: SourceNullify}, nil
	}

	var missing []shellCall
	var last Decision
	suspended := false
	for _, seg := range a.segments {
		d, ok, suspendedBy := e.allowSegment(seg.words, dirs)
		suspended = suspended || len(suspendedBy) > 0
		if !ok {
			missing = append(missing, seg)
			continue
		}
		last = d
	}
	if len(missing) == 0 {
		return last, &linkQuery{segments: a.segments, dirs: dirs}
	}
	reason := reasonCommand
	if suspended {
		reason = reasonSuspended
	}
	return Decision{Behavior: Ask, Reason: reason, Source: SourceNullify, Suggestions: e.shellSuggestions(missing, dirs)}, nil
}

// shellPaths returns the paths that the words of a command can name, relative to any folder the command can be in,
// as absolute slash paths, folded when needed, with and without links resolved. Glob and brace words add every path
// they expand to. Credential stores, Nullify's own folder and Read and Edit deny rules are checked against them.
func (e *engineImpl) shellPaths(a shellAnalysis, dirs []string) []string {
	words := a.pathArgs
	for _, line := range a.lines {
		words = append(words, line...)
	}
	var out []string
	for _, dir := range dirs {
		for _, w := range words {
			out = append(out, e.wordPaths(dir, w)...)
		}
		for _, p := range a.patterns {
			matches, _ := e.expandWord(dir, p)
			for _, m := range matches {
				out = append(out, e.wordPaths(dir, m)...)
			}
		}
	}
	return out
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
// Every word that a wildcard matched and that looks like a path must stay inside the project. When no rule allows
// the command, suspendedBy holds the rules that matched but are suspended after an edit was accepted automatically.
func (e *engineImpl) allowSegment(words, dirs []string) (d Decision, ok bool, suspendedBy []ruleKey) {
	if isOpaque(words) || hasDeniedFlag(words) {
		return Decision{}, false, nil
	}
	for _, src := range sourceOrder {
		for _, c := range e.sets[src].allow {
			if c.rule.Tool != ToolBash || !e.patternAllows(c, words, dirs) {
				continue
			}
			key := ruleKey{source: src, rule: c.rule}
			if e.suspended(key) {
				suspendedBy = append(suspendedBy, key)
				continue
			}
			r := c.rule
			return Decision{Behavior: Allow, Reason: ruleReason(Allow, r), Rule: &r, Source: src}, true, nil
		}
	}
	return Decision{}, false, suspendedBy
}

// suspended reports whether an allow rule is suspended because an edit was accepted automatically. A git rule stays
// active when no file that the edit wrote can make it run code (see gitWildcards). A rule that the user approved a
// command for after the last such edit stays active.
func (e *engineImpl) suspended(key ruleKey) bool {
	if !e.editAutoApproved || e.lifted[key] {
		return false
	}
	return !gitWildcards[key.rule.Specifier] || e.pathReachesProject() || !e.git.refusesBareRepos()
}

// suspendedRules returns the suspended allow rules that match a call of command that no rule allows. The caller
// holds e.mu.
func (e *engineImpl) suspendedRules(command string) []ruleKey {
	a := analyzeShell(command)
	dirs, _ := e.shellDirs(a.cdTargets)
	var out []ruleKey
	for _, seg := range a.segments {
		_, _, suspendedBy := e.allowSegment(seg.words, dirs)
		out = append(out, suspendedBy...)
	}
	return out
}

func (e *engineImpl) patternAllows(c compiledRule, words, dirs []string) bool {
	if gitWildcards[c.rule.Specifier] && (!gitReadOnly(words) || !gitPlainWords(words)) {
		return false
	}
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
// option names removed. For a short option word with no "=", such as -o.envrc or -uoAGENTS.md, each text after the
// first option letter can be an attached value, so each is a candidate. ok is false for an option word that holds a
// path in a form that cannot be split, such as -o/tmp/x.
func pathCandidates(w string) ([]string, bool) {
	if strings.HasPrefix(w, "-") {
		_, v, ok := strings.Cut(w, "=")
		switch {
		case ok:
			return pathCandidates(v)
		case strings.ContainsAny(w, `/\`):
			return nil, false
		case strings.HasPrefix(w, "--") || len(w) <= 2:
			return nil, true
		}
		var out []string
		for i := range w[2:] {
			out = append(out, w[2+i:])
		}
		return out, true
	}
	_, v, ok := strings.Cut(w, "=")
	if !ok {
		return append([]string{w}, revisionPath(w)...), true
	}
	rest, ok := pathCandidates(v)
	if !ok {
		return nil, false
	}
	return append([]string{w}, rest...), true
}

// revisionPath returns the path in a word of the form <revision>:<path>, such as HEAD:a.txt, :a.txt or :0:a.txt,
// which git show reads. A ":" inside braces, as in HEAD@{10:00}, is part of the revision. A text after "://", as in a
// URL, is not a path. Pathspec magic and globs are not read; the curated git rules do not match such words.
func revisionPath(w string) []string {
	depth := 0
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case '{':
			depth++
		case '}':
			depth = max(depth-1, 0)
		case ':':
			if depth > 0 {
				continue
			}
			p := w[i+1:]
			if i == 0 && len(p) >= 2 && p[0] >= '0' && p[0] <= '3' && p[1] == ':' {
				p = p[2:]
			}
			if p == "" || strings.HasPrefix(p, "//") {
				return nil
			}
			return []string{p}
		}
	}
	return nil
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
// the command can be in. A bare name that is not a file yet must not name a protected file, because the command can
// create it.
func (e *engineImpl) wildcardWordOK(dirs []string, w string) bool {
	candidates, ok := pathCandidates(w)
	if !ok {
		return false
	}
	for _, dir := range dirs {
		for _, v := range candidates {
			if !e.looksLikePath(dir, v) {
				if e.guards.isProtected(foldString(slashClean(filepath.Join(dir, v)), e.fold)) {
					return false
				}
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

// shellRulePaths returns the paths that Read and Edit deny rules are checked against: the paths that the words of a
// command can name, as for shellPaths, and also bare names of files that do not exist yet, because the command can
// create them. Option words, a program name without a slash, and the subcommand and target names that pathWords
// removes do not count.
func (e *engineImpl) shellRulePaths(a shellAnalysis, dirs []string) []string {
	words := a.ruleArgs
	for _, line := range a.lines {
		words = append(words, pathWords(line)...)
	}
	var out []string
	for _, dir := range dirs {
		for _, w := range words {
			candidates, _ := pathCandidates(w)
			if !strings.HasPrefix(w, "-") {
				candidates = append(candidates, w)
			}
			for _, v := range candidates {
				if v == "" {
					continue
				}
				if !e.looksLikePath(dir, v) {
					out = append(out, foldString(slashClean(filepath.Join(dir, v)), e.fold))
					continue
				}
				lexical, resolved := e.wordPath(dir, v)
				out = append(out, lexical)
				if resolved != "" {
					out = append(out, resolved)
				}
			}
		}
		for _, p := range a.patterns {
			matches, _ := e.expandWord(dir, p)
			for _, m := range matches {
				out = append(out, e.wordPaths(dir, m)...)
			}
		}
	}
	return out
}

// wordPaths returns the paths that a command word can name relative to dir, with and without links resolved. A bare
// name counts when a file of that name exists, because it can be a link.
func (e *engineImpl) wordPaths(dir, w string) []string {
	candidates, _ := pathCandidates(w)
	candidates = append(candidates, w)
	for _, c := range candidates {
		if v, ok := strings.CutPrefix(c, "@"); ok {
			candidates = append(candidates, v)
		}
	}
	var out []string
	for _, v := range candidates {
		if !e.looksLikePath(dir, v) && !strings.HasPrefix(v, "$HOME") && !strings.HasPrefix(v, "${HOME}") {
			continue
		}
		lexical, resolved := e.wordPath(dir, v)
		out = append(out, lexical)
		if resolved != "" {
			out = append(out, resolved)
		}
	}
	return out
}

const (
	// gitVersionTimeout bounds the run of git --version.
	gitVersionTimeout = 2 * time.Second
	// gitVersionWaitDelay bounds the wait for the output of git --version after it is stopped.
	gitVersionWaitDelay = 500 * time.Millisecond
)

// gitCheck finds once whether the git on PATH is 2.38 or later. Older git ignores safe.bareRepository, so it can use
// a bare repository that an edit planted in the folder, with its config. Until the check is complete, and when it
// fails, git counts as older.
type gitCheck struct {
	once    sync.Once
	started atomic.Bool
	done    chan struct{}
	safe    atomic.Bool
}

func newGitCheck() *gitCheck {
	return &gitCheck{done: make(chan struct{})}
}

// start runs git --version in the background, once. It runs nothing when reachesProject is true, because then the
// git on PATH can be a file from the project.
func (g *gitCheck) start(reachesProject bool) {
	g.once.Do(func() {
		g.started.Store(true)
		if reachesProject {
			close(g.done)
			return
		}
		go func() {
			defer close(g.done)
			ctx, cancel := context.WithTimeout(context.Background(), gitVersionTimeout)
			defer cancel()
			cmd := exec.CommandContext(ctx, "git", "--version")
			cmd.WaitDelay = gitVersionWaitDelay
			out, err := cmd.Output()
			if err != nil {
				return
			}
			var major, minor int
			if _, err := fmt.Sscanf(string(out), "git version %d.%d", &major, &minor); err != nil {
				return
			}
			g.safe.Store(major > 2 || (major == 2 && minor >= 38))
		}()
	})
}

// wait returns when a started check is complete or ctx ends. It returns at once when no check started.
func (g *gitCheck) wait(ctx context.Context) {
	if !g.started.Load() {
		return
	}
	select {
	case <-g.done:
	case <-ctx.Done():
	}
}

// refusesBareRepos reports whether the check is complete and found git 2.38 or later.
func (g *gitCheck) refusesBareRepos() bool {
	return g.safe.Load()
}

// pathReachesProject reports whether a folder in PATH is relative or inside the project. Then a program file that an
// edit writes there can run in place of the program that a command names.
func (e *engineImpl) pathReachesProject() bool {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if !filepath.IsAbs(dir) {
			return true
		}
		lexical, resolved := e.wordPath(dir, ".")
		if e.guards.insideRoot(lexical) || (resolved != "" && e.guards.insideRoot(resolved)) {
			return true
		}
	}
	return false
}
