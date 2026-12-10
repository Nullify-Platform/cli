package permissions

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// planMessage is the denial reason for changes in plan mode. It is sent to the model.
const planMessage = "The user is in plan mode. You can read and search files, but you cannot change files or run " +
	"commands. Describe your plan instead; the user will switch modes to let you carry it out."

const (
	reasonNullifyStore   = "Nullify never lets local tools touch its own settings and credentials or your credential stores."
	reasonSettingsFile   = "Local tools cannot change the project's Nullify settings file."
	reasonSystem         = "Local tools cannot use system device and process files."
	reasonUnresolvable   = "The path cannot be resolved (a broken or looping symbolic link)."
	reasonProtected      = "This file controls tools, hooks or automation, or is outside the project, so a change always needs approval."
	reasonSensitive      = "This file may hold secrets. Its contents are sent to Nullify if you allow the read."
	reasonOutside        = "This path is outside the project folder."
	reasonEdit           = "This change needs your approval."
	reasonCommand        = "This command needs your approval."
	reasonComplex        = "This command uses shell features (expansions, redirects, subshells, background jobs) that rules cannot check, so it needs your approval."
	reasonUnparsed       = "This command could not be parsed, so it needs your approval."
	reasonSuspended      = "Commands ask again after edits were accepted automatically, until you approve a command."
	reasonPathDenyRule   = "A word in this command names a path that a deny rule blocks, so it needs your approval: "
	reasonWalkedDenyRule = "This command reads or changes every file in a folder that holds paths a deny rule blocks, so it needs your approval: "
	reasonCommandDenied  = "A word in this command names one of your credential stores or Nullify's own folder."
	reasonLinkOut        = "This command can read a symbolic link to a credential store or to a folder outside the project, or the check for such links did not complete, so it needs your approval."
	reasonWindowsPrefix  = "The path is not allowed: "
	reasonDeniedByRule   = "A deny rule blocks this: "
	reasonAskedByRule    = "An ask rule needs approval for this: "
)

type engineImpl struct {
	opts    Options
	fold    bool
	anchors map[Source]pathAnchors
	guards  guards

	current atomic.Pointer[Mode]
	links   linkScans

	mu   sync.Mutex
	sets map[Source]ruleSet
	// editAutoApproved makes allow rules that can run code ask, except the rules in lifted. An edit that acceptEdits
	// mode or an Edit allow rule allows sets it.
	editAutoApproved bool
	// lifted holds the rules that the user approved a suspended command for after the last automatic edit.
	lifted map[ruleKey]bool
	// edits counts the edits accepted automatically.
	edits uint64

	git *gitCheck

	// extra holds the guards of the folders that AddDir added. The file tools treat them as the project folder.
	extra []guards
}

// ruleKey names one rule of one source.
type ruleKey struct {
	source Source
	rule   Rule
}

// sourceOrder is the order in which rules are listed and checked.
var sourceOrder = []Source{SourceUser, SourceProject, SourceLocal, SourceSession}

func load(ctx context.Context, opts Options) (*Engine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.Cwd == "" {
		opts.Cwd = opts.Root
	}
	fold := foldCase(opts.GOOS)
	e := &engineImpl{
		opts: opts,
		fold: fold,
		anchors: map[Source]pathAnchors{
			SourceUser:    {base: opts.Home, cwd: opts.Cwd, home: opts.Home},
			SourceProject: {base: opts.Root, cwd: opts.Cwd, home: opts.Home},
			SourceLocal:   {base: opts.Root, cwd: opts.Cwd, home: opts.Home},
			SourceSession: {base: opts.Root, cwd: opts.Cwd, home: opts.Home},
		},
		guards: newGuards(opts.Root, opts.Home, opts.GOOS),
		git:    newGitCheck(),
		sets:   map[Source]ruleSet{SourceSession: {source: SourceSession}},
	}

	files := map[Source]string{
		SourceUser:    userSettingsPath(opts.Home),
		SourceProject: projectSettingsPath(opts.Root),
		SourceLocal:   filepath.Join(localSettingsDir(opts.Home, opts.Root), "settings.json"),
	}
	for _, src := range []Source{SourceUser, SourceProject, SourceLocal} {
		s, err := readSettings(files[src])
		if err != nil {
			return nil, err
		}
		rs, err := compileSettings(src, files[src], s, e.anchors[src], fold)
		if err != nil {
			return nil, err
		}
		e.sets[src] = rs
	}

	m := ModeDefault
	switch {
	case opts.Mode != "":
		m = opts.Mode
	case e.sets[SourceLocal].defaultMode != "":
		m = e.sets[SourceLocal].defaultMode
	case e.sets[SourceUser].defaultMode != "":
		m = e.sets[SourceUser].defaultMode
	}
	if _, err := ParseMode(string(m)); err != nil {
		return nil, fmt.Errorf("mode %q: %w", m, err)
	}
	e.current.Store(&m)
	return &Engine{impl: e}, nil
}

func (e *engineImpl) mode() Mode {
	return *e.current.Load()
}

func (e *engineImpl) setMode(m Mode) {
	if _, err := ParseMode(string(m)); err != nil {
		return
	}
	e.current.Store(&m)
}

func (e *engineImpl) beginTurn() {
	e.links.clear()
}

// decide evaluates req under e.mu. The search for symbolic links that an allowed command still needs runs after
// e.mu is released, and the check of the git version runs in the background, so neither blocks the other methods
// of the engine. A command waits for a check of the git version that is running.
func (e *engineImpl) decide(ctx context.Context, callID string, req Request) (Decision, *Grant) {
	if req.Tool == ToolBash {
		e.git.wait(ctx)
	}

	e.mu.Lock()
	d, autoEdit, links := e.evaluate(req)
	if d.Behavior == Allow && autoEdit {
		e.editAutoApproved = true
		e.lifted = nil
		e.edits++
	}
	e.mu.Unlock()

	if d.Behavior == Allow && autoEdit {
		e.git.start(e.pathReachesProject())
	}

	if d.Behavior == Allow && links != nil {
		switch scan := e.searchFolders(ctx, *links); {
		case scan.linkOut:
			d = Decision{Behavior: Ask, Reason: reasonLinkOut, Source: SourceNullify}
		case scan.listsHidden && links.ignoreAsk != nil:
			d = *links.ignoreAsk
		}
	}
	if d.Behavior != Allow {
		return d, nil
	}
	e.links.clearIfChanges(req)
	return d, &Grant{callID: callID}
}

func (e *engineImpl) approve(callID string, req Request, d Decision, s *Suggestion) (*Grant, error) {
	if d.Behavior == Deny {
		return nil, ErrDenied
	}
	e.mu.Lock()
	fresh, _, _ := e.evaluate(req)
	edits := e.edits
	e.mu.Unlock()
	if fresh.Behavior == Deny {
		return nil, ErrDenied
	}
	if s != nil {
		offered := false
		for _, o := range fresh.Suggestions {
			if reflect.DeepEqual(o, *s) {
				offered = true
				break
			}
		}
		if !offered {
			return nil, ErrUnknownSuggestion
		}
		for _, r := range s.Rules {
			if err := e.addRule(s.Scope, Allow, r); err != nil {
				return nil, err
			}
		}
		if s.Mode != "" {
			e.setMode(s.Mode)
		}
	}
	if fresh.Reason == reasonSuspended {
		e.liftSuspension(req.Command, edits)
	}
	e.links.clearIfChanges(req)
	return &Grant{callID: callID}, nil
}

// liftSuspension ends the suspension of the allow rules that match command, after the user approved it. It does
// nothing when an edit was accepted automatically after the approval was checked, because the user did not see it.
func (e *engineImpl) liftSuspension(command string, edits uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.edits != edits {
		return
	}
	if e.lifted == nil {
		e.lifted = map[ruleKey]bool{}
	}
	for _, key := range e.suspendedRules(command) {
		e.lifted[key] = true
	}
}

func (e *engineImpl) addRule(scope Scope, b Behavior, r Rule) error {
	if b != Allow && b != Ask && b != Deny {
		return ErrInvalidScope
	}
	if err := validateRule(r); err != nil {
		return err
	}
	switch scope {
	case ScopeSession:
		c, err := compileRule(r, b, e.anchors[SourceSession], e.fold)
		if err != nil {
			return err
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		rs := e.sets[SourceSession]
		rs.allow, rs.ask, rs.deny = appendRule(rs, b, c)
		e.sets[SourceSession] = rs
		return nil
	case ScopeLocal:
		s, err := addLocalRule(e.opts.Home, e.opts.Root, b, r)
		if err != nil {
			return err
		}
		file := filepath.Join(localSettingsDir(e.opts.Home, e.opts.Root), "settings.json")
		rs, err := compileSettings(SourceLocal, file, s, e.anchors[SourceLocal], e.fold)
		if err != nil {
			return err
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.sets[SourceLocal] = rs
		return nil
	default:
		return ErrInvalidScope
	}
}

func appendRule(rs ruleSet, b Behavior, c compiledRule) (allow, ask, deny []compiledRule) {
	allow, ask, deny = rs.allow, rs.ask, rs.deny
	switch b {
	case Allow:
		allow = append(allow, c)
	case Ask:
		ask = append(ask, c)
	case Deny:
		deny = append(deny, c)
	}
	return allow, ask, deny
}

func (e *engineImpl) rules() []RuleEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []RuleEntry
	for _, src := range sourceOrder {
		rs := e.sets[src]
		for _, c := range rs.deny {
			out = append(out, RuleEntry{Rule: c.rule, Behavior: Deny, Source: src})
		}
		for _, c := range rs.ask {
			out = append(out, RuleEntry{Rule: c.rule, Behavior: Ask, Source: src})
		}
		for _, c := range rs.allow {
			out = append(out, RuleEntry{Rule: c.rule, Behavior: Allow, Source: src})
		}
		for _, r := range rs.ignored {
			out = append(out, RuleEntry{Rule: r, Behavior: Allow, Source: src, Ignored: true,
				Note: "project allow rules are ignored; add the rule to your own settings to use it"})
		}
	}
	return out
}

// evaluate returns the decision for req. autoEdit is true when an edit is allowed without asking the user, by
// acceptEdits mode or by an Edit allow rule. links is the search for symbolic links that an allowed command still
// needs, or nil. The caller holds e.mu.
func (e *engineImpl) evaluate(req Request) (Decision, bool, *linkQuery) {
	switch req.Tool {
	case ToolBash:
		d, links := e.evaluateShell(req.Command)
		return d, false, links
	case ToolRead, ToolEdit:
		d, autoEdit := e.evaluatePaths(req)
		return d, autoEdit, nil
	default:
		return Decision{Behavior: Deny, Reason: "Unknown tool.", Source: SourceNullify}, false, nil
	}
}

// evaluatePaths decides a file request. Every path is decided on its own and the strictest decision wins.
func (e *engineImpl) evaluatePaths(req Request) (Decision, bool) {
	if len(req.Paths) == 0 {
		return Decision{Behavior: Deny, Reason: "The request names no path.", Source: SourceNullify}, false
	}
	var worst Decision
	autoEdit := false
	for i, a := range req.Paths {
		d, auto := e.evaluatePath(req.Tool, a)
		if i == 0 || d.Behavior < worst.Behavior {
			worst = d
		}
		autoEdit = autoEdit || auto
	}
	return worst, autoEdit && worst.Behavior == Allow
}

// pathForms returns the requested and the resolved path as absolute slash paths, folded when needed.
func (e *engineImpl) pathForms(a Access) (requested, resolved string) {
	norm := func(p string) string {
		if p == "" {
			return ""
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(e.opts.Cwd, p)
		}
		return foldString(slashClean(p), e.fold)
	}
	return norm(a.Requested), norm(a.Resolved)
}

func (e *engineImpl) evaluatePath(tool ToolKind, a Access) (Decision, bool) {
	write := tool == ToolEdit || a.Write
	if e.opts.GOOS == "windows" {
		if why := windowsProblem(a.Requested); why != "" {
			return Decision{Behavior: Deny, Reason: reasonWindowsPrefix + why, Source: SourceNullify}, false
		}
	}
	requested, resolved := e.pathForms(a)
	if resolved == "" || requested == "" {
		return Decision{Behavior: Deny, Reason: reasonUnresolvable, Source: SourceNullify}, false
	}
	both := []string{requested, resolved}

	// Hard denials.
	for _, p := range both {
		if e.guards.hardDenied(p, false) {
			return Decision{Behavior: Deny, Reason: reasonNullifyStore, Source: SourceNullify}, false
		}
		if e.guards.hardDenied(p, true) {
			return Decision{Behavior: Deny, Reason: reasonSystem, Source: SourceNullify}, false
		}
		if write && e.isSettingsFile(p) {
			return Decision{Behavior: Deny, Reason: reasonSettingsFile, Source: SourceNullify}, false
		}
	}

	// Deny rules.
	if d, ok := e.matchPathRules(both, ruleKinds(tool, true), Deny, false); ok {
		return d, false
	}

	if write && e.mode() == ModePlan {
		return Decision{Behavior: Deny, Reason: planMessage, Source: SourceNullify}, false
	}

	if d, ok := e.matchPathRules(both, []ToolKind{toolOrEdit(tool, write)}, Ask, false); ok {
		return d, false
	}

	inside := e.inside(requested) && e.inside(resolved)
	if write {
		if e.isProtected(requested) || e.isProtected(resolved) {
			return Decision{Behavior: Ask, Reason: reasonProtected, Source: SourceNullify}, false
		}
		if d, ok := e.matchPathRules(both, []ToolKind{ToolEdit}, Allow, true); ok {
			return d, true
		}
		if e.mode() == ModeAcceptEdits {
			return Decision{Behavior: Allow, Reason: "Accepted automatically in accept edits mode.", Source: SourceNullify}, true
		}
		return Decision{Behavior: Ask, Reason: reasonEdit, Source: SourceNullify, Suggestions: []Suggestion{{
			Label: "Yes, and accept edits for the rest of this session",
			Scope: ScopeSession,
			Mode:  ModeAcceptEdits,
		}}}, false
	}

	sensitive := e.guards.isSensitive(requested) || e.guards.isSensitive(resolved)
	if sensitive {
		if d, ok := e.matchPathRules(both, []ToolKind{ToolRead}, Allow, true, namingRulesOnly); ok {
			return d, false
		}
		return Decision{Behavior: Ask, Reason: reasonSensitive, Source: SourceNullify,
			Suggestions: e.readSuggestion(a, true)}, false
	}
	if d, ok := e.matchPathRules(both, []ToolKind{ToolRead, ToolEdit}, Allow, true); ok {
		return d, false
	}
	if inside {
		return Decision{Behavior: Allow, Reason: "Reads inside the project folder are allowed.", Source: SourceNullify}, false
	}
	return Decision{Behavior: Ask, Reason: reasonOutside, Source: SourceNullify, Suggestions: e.readSuggestion(a, false)}, false
}

// ruleKinds returns the rule families that apply to a tool. Read deny rules also cover edits.
func ruleKinds(tool ToolKind, deny bool) []ToolKind {
	if tool == ToolEdit && deny {
		return []ToolKind{ToolEdit, ToolRead}
	}
	return []ToolKind{tool}
}

func toolOrEdit(tool ToolKind, write bool) ToolKind {
	if write {
		return ToolEdit
	}
	return tool
}

// namingRulesOnly keeps only rules that name a file, which are the only rules that clear the sensitive-file check.
func namingRulesOnly(c compiledRule) bool {
	return c.rule.Tool == ToolRead && c.rule.Specifier != "" && c.path.namesFile
}

// matchPathRules looks for a rule of behavior b that matches. Deny and ask rules match when any path matches;
// allow rules (all == true) need every path to match. Project allow rules are never loaded.
func (e *engineImpl) matchPathRules(paths []string, kinds []ToolKind, b Behavior, all bool,
	filters ...func(compiledRule) bool) (Decision, bool) {
	for _, src := range sourceOrder {
		rs := e.sets[src]
		list := rs.deny
		switch b {
		case Ask:
			list = rs.ask
		case Allow:
			list = rs.allow
		}
		var patterns []pathPattern
		var rules []Rule
		for _, c := range list {
			if !containsKind(kinds, c.rule.Tool) || !passes(c, filters) {
				continue
			}
			patterns = append(patterns, c.path)
			rules = append(rules, c.rule)
		}
		if len(patterns) == 0 {
			continue
		}
		hit := -1
		matched := 0
		for _, p := range paths {
			if i := matchList(patterns, p); i >= 0 {
				hit = i
				matched++
			}
		}
		if hit < 0 || (all && matched != len(paths)) {
			continue
		}
		r := rules[hit]
		return Decision{Behavior: b, Reason: ruleReason(b, r), Rule: &r, Source: src}, true
	}
	return Decision{}, false
}

func ruleReason(b Behavior, r Rule) string {
	switch b {
	case Deny:
		return reasonDeniedByRule + r.String()
	case Ask:
		return reasonAskedByRule + r.String()
	default:
		return "Allowed by " + r.String()
	}
}

func passes(c compiledRule, filters []func(compiledRule) bool) bool {
	for _, f := range filters {
		if !f(c) {
			return false
		}
	}
	return true
}

func containsKind(kinds []ToolKind, k ToolKind) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// readSuggestion offers a rule for a read that asks: the file itself for a sensitive file, else its folder. A folder
// that would cover far more than the user asked for is never offered: the file itself is offered instead, or nothing
// for a folder.
func (e *engineImpl) readSuggestion(a Access, file bool) []Suggestion {
	if a.Resolved == "" || filepath.VolumeName(a.Resolved) != "" {
		return nil
	}
	target := filepath.ToSlash(filepath.Clean(a.Resolved))
	spec := "/" + target
	if !file {
		dir := path.Dir(target)
		info, err := os.Stat(a.Resolved)
		isDir := err == nil && info.IsDir()
		if isDir {
			dir = target
		}
		switch {
		case !e.broadFolder(dir):
			spec = "/" + dir + "/**"
		case isDir:
			return nil
		}
	}
	if hasGlobMeta(strings.TrimSuffix(spec, "/**")) {
		return nil
	}
	r := Rule{Tool: ToolRead, Specifier: spec}
	if validateRule(r) != nil {
		return nil
	}
	return []Suggestion{{
		Label: "Yes, and don't ask again for: " + r.String(),
		Rules: []Rule{r},
		Scope: ScopeLocal,
	}}
}

// broadFolder reports whether a rule for every file in dir would cover far more than one request: the top folder,
// the home folder or a folder that holds it, a system folder one or two levels below the top, or a settings folder at
// the top of the home folder, such as ~/.config or ~/Library.
func (e *engineImpl) broadFolder(dir string) bool {
	dir = foldString(slashClean(dir), e.fold)
	homes := []string{e.opts.Home}
	if resolved, err := filepath.EvalSymlinks(e.opts.Home); err == nil {
		homes = append(homes, resolved)
	}
	for _, h := range homes {
		home := foldString(slashClean(h), e.fold)
		if _, ok := relWithin(dir, home); ok {
			return true
		}
		if rel, ok := relWithin(home, dir); ok {
			return !strings.Contains(rel, "/") && (strings.HasPrefix(rel, ".") || strings.EqualFold(rel, "Library"))
		}
	}
	return strings.Count(strings.Trim(dir, "/"), "/") < 2
}
