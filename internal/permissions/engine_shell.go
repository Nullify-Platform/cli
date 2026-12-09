package permissions

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path"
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
	walked, walkedDeny, hiddenOnly := e.walkedFolderDenyRule(a, dirs)
	if walkedDeny && !hiddenOnly && (!a.parsed || !a.simple || !dirsKnown) {
		return walked, nil
	}
	if !a.parsed {
		return Decision{Behavior: Ask, Reason: reasonUnparsed, Source: SourceNullify}, nil
	}
	if !a.simple || !dirsKnown {
		return Decision{Behavior: Ask, Reason: reasonComplex, Source: SourceNullify}, nil
	}

	d, links = e.allowSegments(a, dirs, walked, walkedDeny && !hiddenOnly)
	if links != nil && hiddenOnly {
		if ignoreAsk, _ := e.allowSegments(a, dirs, walked, true); ignoreAsk.Behavior != Allow {
			links.ignoreAsk = &ignoreAsk
		}
	}
	return d, links
}

// allowSegments decides a simple command from the allow rules of each of its commands. With walkedDeny, a command
// that reads or changes the files below the folders that it walks needs a rule that matches it exactly, and the
// decision asks with the reason of walked.
func (e *engineImpl) allowSegments(a shellAnalysis, dirs []string, walked Decision, walkedDeny bool) (
	Decision, *linkQuery,
) {
	var missing []shellCall
	var last Decision
	suspended := false
	for _, seg := range a.segments {
		d, ok, suspendedBy := e.allowSegment(seg.words, dirs)
		suspended = suspended || len(suspendedBy) > 0
		if !ok || (walkedDeny && walksFolderContents(seg.words) && !d.Rule.exactBash()) {
			missing = append(missing, seg)
			continue
		}
		last = d
	}
	if len(missing) == 0 {
		return last, &linkQuery{segments: a.segments, dirs: dirs}
	}
	suggestions := e.shellSuggestions(missing, dirs, walkedDeny)
	if walkedDeny {
		walked.Suggestions = suggestions
		return walked, nil
	}
	reason := reasonCommand
	if suspended {
		reason = reasonSuspended
	}
	return Decision{Behavior: Ask, Reason: reason, Source: SourceNullify, Suggestions: suggestions}, nil
}

// patternFirstPrograms take a search pattern, not a path, as their first word that is not an option.
var patternFirstPrograms = map[string]bool{
	"rg": true, "grep": true, "egrep": true, "fgrep": true, "ag": true, "ack": true, "fd": true, "fdfind": true,
}

// walkedFolder is a folder that a call reads recursively.
type walkedFolder struct {
	path        string
	skipsHidden bool // the call does not read hidden files below the folder (see skipsHiddenFiles)
}

// walkedFolderDenyRule looks for a deny rule for a path in a folder that a command reads recursively, such as rg or
// grep -r. Such a command reads the files below the folders that it names, and the folder it runs in when it names
// no path, so a deny rule for a file below them makes the command ask: a Read rule for a program that reads file
// contents, an Edit rule for a program that changes files, such as rm -r. A program that reads only names, such as
// find, does not count. A call that runs only after a cd ran with success is checked in the folders after the cd.
// hiddenOnly is true when each rule that matches can only match hidden files below a folder of a call that skips
// hidden files. Such a call reads them only when an ignore file lists them, so the decision then applies only when
// the search of the folders finds such an ignore file (see linkQuery).
func (e *engineImpl) walkedFolderDenyRule(a shellAnalysis, dirs []string) (d Decision, ok, hiddenOnly bool) {
	folders := map[ToolKind][]walkedFolder{}
	for _, c := range a.calls {
		if !walksFolderContents(c.words) {
			continue
		}
		tool, _ := walkedRuleTool(c.words)
		skipsHidden := skipsHiddenFiles(c.words)
		callDirs := dirs
		if c.cdsBefore > 0 {
			if after, known := e.dirsAfter(a.cdTargets[:c.cdsBefore]); known {
				callDirs = after
			}
		}
		for _, dir := range callDirs {
			for _, f := range e.walkedFolders(c.words, dir) {
				folders[tool] = append(folders[tool], walkedFolder{path: f, skipsHidden: skipsHidden})
			}
		}
	}
	var hidden *Decision
	for _, src := range sourceOrder {
		for _, c := range e.sets[src].deny {
			if c.rule.Tool != ToolRead && c.rule.Tool != ToolEdit {
				continue
			}
			for _, f := range folders[c.rule.Tool] {
				if !c.path.mayMatchBelow(f.path) {
					continue
				}
				r := c.rule
				d := Decision{Behavior: Ask, Reason: reasonWalkedDenyRule + r.String(), Rule: &r, Source: src}
				if !f.skipsHidden || !c.path.onlyHiddenBelow(f.path) {
					return d, true, false
				}
				if hidden == nil {
					hidden = &d
				}
			}
		}
	}
	if hidden != nil {
		return *hidden, true, true
	}
	return Decision{}, false, false
}

// skipsHiddenFiles reports whether a call of rg does not read hidden files, whose names start with ".", in the
// folders that it walks, unless an ignore file lists them. --hidden, -. and -uu read them, and so can -g, --iglob,
// -t and --type-add, whose globs can name them, an --ignore-file, and a config file that RIPGREP_CONFIG_PATH names
// when --no-config is not given. Every short option group with u, ".", g or t counts.
func skipsHiddenFiles(words []string) bool {
	if path.Base(words[0]) != "rg" {
		return false
	}
	noConfig := false
	for _, w := range words[1:] {
		switch {
		case w == "--":
			return noConfig || os.Getenv("RIPGREP_CONFIG_PATH") == ""
		case w == "--no-config":
			noConfig = true
		case strings.HasPrefix(w, "--"):
			name, _, _ := strings.Cut(w, "=")
			if name == "--hidden" || name == "--unrestricted" || name == "--type" || name == "--type-add" ||
				strings.HasPrefix(name, "--glob") || strings.HasPrefix(name, "--iglob") ||
				strings.HasPrefix(name, "--ignore-file") {
				return false
			}
		case strings.HasPrefix(w, "-") && strings.ContainsAny(w, "u.gt"):
			return false
		}
	}
	return noConfig || os.Getenv("RIPGREP_CONFIG_PATH") == ""
}

// walkedFolders returns the folders that a call which reads folders recursively can read from dir, as absolute slash
// paths, folded when needed, with and without links resolved: each folder that a word names, and dir itself unless a
// word that is not an option names a file or folder. The first such word of a program such as rg or grep is a
// pattern, so it does not keep dir out.
func (e *engineImpl) walkedFolders(words []string, dir string) []string {
	var out []string
	pathNamed := false
	patternLeft := patternFirstPrograms[path.Base(words[0])]
	for _, w := range words[1:] {
		option := strings.HasPrefix(w, "-")
		candidates, _ := pathCandidates(w)
		for _, v := range candidates {
			if !e.looksLikePath(dir, v) {
				continue
			}
			lexical, resolved := e.wordPath(dir, v)
			if resolved == "" {
				continue
			}
			info, err := os.Stat(filepath.FromSlash(resolved))
			if err != nil {
				continue
			}
			if info.IsDir() {
				out = append(out, lexical, resolved)
			}
			if !option && !patternLeft {
				pathNamed = true
			}
		}
		if !option {
			patternLeft = false
		}
	}
	if !pathNamed {
		out = append(out, foldString(slashClean(dir), e.fold))
	}
	return out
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
// that its cd calls can lead to. known is false when the folders cannot all be found. A cd target with a ".." after a
// symbolic link leads to one folder for cd -L, which reads the ".." before the link, and to another for cd -P, which
// reads it after the link. Both folders are added, and the target counts as a folder that cannot be known. A popd or
// a pushd with no folder leads to a folder that is already in the list (see unknownDir), so it adds none.
func (e *engineImpl) shellDirs(targets []*syntax.Word) ([]string, bool) {
	dirs := []string{e.opts.Cwd}
	known := true
	for _, target := range targets {
		if target == unknownDir {
			continue
		}
		next, stepKnown, err := e.cdStep(dirs, target)
		if err != nil {
			return dirs, false
		}
		known = known && stepKnown
		for _, d := range next {
			if !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
		if len(dirs) > maxShellDirs {
			return dirs[:maxShellDirs], false
		}
	}
	return dirs, known
}

// dirsAfter returns the folders that a call can run in after each cd call of targets ran with success, in order.
// known is false when the folders cannot all be found, such as after a popd.
func (e *engineImpl) dirsAfter(targets []*syntax.Word) ([]string, bool) {
	dirs := []string{e.opts.Cwd}
	for _, target := range targets {
		if target == unknownDir {
			return nil, false
		}
		next, known, err := e.cdStep(dirs, target)
		if err != nil || !known {
			return nil, false
		}
		dirs = slices.Compact(slices.Sorted(slices.Values(next)))
		if len(dirs) > maxShellDirs {
			return nil, false
		}
	}
	return dirs, true
}

// cdStep returns the folders that a cd to target leads to from each folder in dirs. known is false when a target
// with a ".." after a symbolic link leads to different folders for cd -L and cd -P.
func (e *engineImpl) cdStep(dirs []string, target *syntax.Word) ([]string, bool, error) {
	var next []string
	known := true
	for _, dir := range dirs {
		if target == nil {
			next = append(next, e.opts.Home)
			continue
		}
		matches, err := e.expandWord(dir, target)
		if err != nil {
			return nil, false, err
		}
		for _, m := range matches {
			raw := m
			if !filepath.IsAbs(m) {
				raw = joinUncleaned(dir, m)
			}
			logical := filepath.Clean(raw)
			next = append(next, logical)
			physical, perr := ResolvePath(raw)
			viaLogical, lerr := ResolvePath(logical)
			if (perr == nil) != (lerr == nil) || physical != viaLogical {
				known = false
				if perr == nil {
					next = append(next, physical)
				}
			}
		}
	}
	return next, known, nil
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
	return !gitWildcards[key.rule.Specifier] || e.guards.gitRunsCode || e.pathReachesProject() ||
		!e.git.refusesBareRepos()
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
	if path.Base(words[0]) == "go" && !goFlagsOK(words, wild) {
		return false
	}
	if path.Base(words[0]) == "curl" && len(wild) > 0 && !e.curlCallOK(words, dirs) {
		return false
	}
	for _, i := range wild {
		if !e.wildcardWordOK(dirs, words[i]) {
			return false
		}
	}
	return true
}

// shellSuggestions offers one "don't ask again" option that covers every command that is not allowed yet. With
// exactOnly, it offers only rules that match each command exactly.
func (e *engineImpl) shellSuggestions(missing []shellCall, dirs []string, exactOnly bool) []Suggestion {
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
		if wildcard, rc, ok := curatedWildcard(seg.words); ok && !exactOnly && e.specAllows(wildcard, seg.words, dirs) {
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
// first option letter can be an attached value, so each is a candidate. Each candidate also counts in the forms
// that programs such as curl read as a file name (see fileNameForms), and the path of a file:// URL. ok is false for
// an option word that holds a path in a form that cannot be split, such as -o/tmp/x.
func pathCandidates(w string) ([]string, bool) {
	candidates, ok := splitPathCandidates(w)
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, c := range candidates {
		for _, v := range fileNameForms(c) {
			add(v)
			for _, p := range fileURLPaths(v) {
				add(p)
			}
		}
	}
	return out, ok
}

// fileNameForms returns c and the forms of c that can name a file for a program such as curl: the text before the
// first ";" (curl -F "f=@file;type=text/plain"), and the text after a first "@" or "<" (curl -d @file, curl -F
// f=<file) or after the first "@" (curl --data-urlencode name@file), with each file name that a curl form value
// holds in that text (see curlFormFiles).
func fileNameForms(c string) []string {
	forms := []string{c}
	if before, _, found := strings.Cut(c, ";"); found {
		forms = append(forms, before)
	}
	rest, found := strings.CutPrefix(c, "@")
	if !found {
		rest, found = strings.CutPrefix(c, "<")
	}
	if i := strings.Index(c, "@"); !found && i > 0 {
		rest, found = c[i+1:], true
	}
	if !found {
		return forms
	}
	return append(append(forms, rest), curlFormFiles(rest)...)
}

// curlFormFiles returns the file names in the text after the "@" or "<" of a curl form value. curl reads a list of
// names split by ",", each one optionally in double quotes, in which a backslash escapes a quote or a backslash.
// Each name can have parameters after a ";", such as type=text/plain or headers=@file, and a parameter value after
// "@" or "<" names a file too. Each part between "," and ";" also counts as written, with no quotes removed, so that
// a name counts however curl splits the text.
func curlFormFiles(s string) []string {
	out := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' })
	for s != "" {
		var part string
		part, s = curlFormPart(s)
		out = append(out, part)
		if _, v, found := strings.Cut(part, "="); found {
			out = append(out, v)
			if v, found = strings.CutPrefix(v, "@"); !found {
				v, found = strings.CutPrefix(v, "<")
			}
			if found {
				out = append(out, v, strings.Trim(v, `"`))
				if name, _ := curlFormPart(v); name != v {
					out = append(out, name)
				}
			}
		}
	}
	return out
}

// curlFormPart reads one part of a curl form value up to the next "," or ";" outside quotes, and returns it with
// its quotes and escapes removed, and the text after the separator.
func curlFormPart(s string) (part, rest string) {
	var b strings.Builder
	quoted, escaped := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			b.WriteByte(c)
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ',' || c == ';'):
			return b.String(), s[i+1:]
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), ""
}

// fileURLPaths returns the path that a file:// URL names, as written and with percent escapes decoded, or nil for
// text that is not a file:// URL. The host part, such as localhost, and a query or fragment are not part of the
// path.
func fileURLPaths(c string) []string {
	const scheme = "file://"
	if len(c) < len(scheme) || !strings.EqualFold(c[:len(scheme)], scheme) {
		return nil
	}
	_, p, found := strings.Cut(c[len(scheme):], "/")
	if !found {
		return nil
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = "/" + p
	out := []string{p}
	if decoded, err := url.PathUnescape(p); err == nil && decoded != p {
		out = append(out, decoded)
	}
	return out
}

func splitPathCandidates(w string) ([]string, bool) {
	if strings.HasPrefix(w, "-") {
		_, v, ok := strings.Cut(w, "=")
		switch {
		case ok:
			return splitPathCandidates(v)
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
	rest, ok := splitPathCandidates(v)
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
		v = joinUncleaned(e.opts.Home, v[2:])
	case strings.HasPrefix(v, "$HOME/"):
		v = joinUncleaned(e.opts.Home, v[len("$HOME/"):])
	case strings.HasPrefix(v, "${HOME}/"):
		v = joinUncleaned(e.opts.Home, v[len("${HOME}/"):])
	}
	if !filepath.IsAbs(v) {
		v = joinUncleaned(dir, v)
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

// exactBash reports whether r is a Bash rule that matches only one command, with no star.
func (r *Rule) exactBash() bool {
	if r == nil || r.Tool != ToolBash || r.Specifier == "" {
		return false
	}
	p, err := compileBashPattern(r.Specifier)
	return err == nil && p.exact()
}

// walksFolderContents reports whether a call reads or changes the files below the folders that it walks.
func walksFolderContents(words []string) bool {
	_, ok := walkedRuleTool(words)
	return ok && mayWalkFolders(words)
}
