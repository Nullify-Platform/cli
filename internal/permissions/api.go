// Package permissions decides whether a local tool call may run: allow, ask the user, or deny. It owns permission
// modes, allow/ask/deny rules from settings files and workspace trust.
package permissions

import (
	"context"
	"errors"
)

// Mode is the permission mode the user selects with shift+tab.
type Mode string

const (
	// ModeDefault asks before edits and commands.
	ModeDefault Mode = "default"
	// ModeAcceptEdits allows edits inside the trusted root without asking.
	ModeAcceptEdits Mode = "acceptEdits"
	// ModePlan allows reads and searches only.
	ModePlan Mode = "plan"
)

// Next returns the mode that shift+tab selects after m.
func (m Mode) Next() Mode {
	switch m {
	case ModeDefault:
		return ModeAcceptEdits
	case ModeAcceptEdits:
		return ModePlan
	default:
		return ModeDefault
	}
}

// ErrInvalidMode is returned by ParseMode for an unknown mode.
var ErrInvalidMode = errors.New("invalid permission mode")

// ParseMode parses a mode name as used by --permission-mode.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeDefault, ModeAcceptEdits, ModePlan:
		return Mode(s), nil
	default:
		return "", ErrInvalidMode
	}
}

// Behavior is the result of a permission decision.
type Behavior int

const (
	// Deny refuses the call.
	Deny Behavior = iota
	// Ask needs the user's approval.
	Ask
	// Allow runs the call without asking.
	Allow
)

// ToolKind is the rule family of a tool: Read covers read, glob and grep; Edit covers edit and write; Bash covers
// shell. Selfhosted covers the selfhosted tool and
// Browser the browser tools, which no rule matches.
type ToolKind int

const (
	ToolRead ToolKind = iota
	ToolEdit
	ToolBash
	ToolSelfhosted
	ToolBrowser
)

// Rule is one permission rule, written as Tool(specifier), for example Bash(go test *).
type Rule struct {
	Tool      ToolKind
	Specifier string
}

// Source names where a rule or decision came from.
type Source int

const (
	SourceNullify Source = iota // built in; cannot be changed
	SourceUser                  // ~/.nullify/settings.json
	SourceProject               // <root>/.nullify/settings.json (deny and ask only in v1)
	SourceLocal                 // ~/.nullify/projects/<key>/settings.json
	SourceSession               // this session only
	SourceManaged               // the organisation's managed settings; always checked first
)

// Scope is where an approved suggestion stores its rule.
type Scope int

const (
	ScopeSession Scope = iota
	ScopeLocal
)

// Suggestion is an extra approval option, such as "Yes, and don't ask again for: go test *".
type Suggestion struct {
	Label    string
	Rules    []Rule
	Scope    Scope
	Mode     Mode // non-empty: approving also switches to this mode
	RunsCode bool // the rule lets commands run code from the folder; the TUI labels it
}

// Decision is the engine's answer for one request.
type Decision struct {
	Behavior    Behavior
	Reason      string // shown to the user; for Deny also sent to the model
	Rule        *Rule
	Source      Source
	Suggestions []Suggestion
}

// Access is one file path a request touches.
type Access struct {
	Requested string
	Resolved  string
	Write     bool
}

// Request describes one tool call for a decision.
type Request struct {
	Tool    ToolKind
	Paths   []Access
	Command string // ToolBash only
	// Change is set for a ToolSelfhosted request that changes the installation, and for a ToolBrowser request that
	// reaches past the app under test.
	Change bool
}

// Grant lets one prepared call run. Only Engine creates a Grant.
type Grant struct {
	callID string
}

// CallID returns the call the grant was issued for.
func (g *Grant) CallID() string { return g.callID }

// RuleEntry is one rule as listed by /permissions.
type RuleEntry struct {
	Rule     Rule
	Behavior Behavior
	Source   Source
	Ignored  bool   // true for project allow rules, which v1 does not honour
	Note     string // why it is ignored, or other detail
}

// Options configures Load.
type Options struct {
	Root string // trusted root (git root or cwd)
	// Scope is a folder in Root that the session may use without approval. A path in Root but not in Scope is
	// outside the project: a read or a write there asks. An empty Scope, or a Scope that is not in Root, is Root.
	Scope string
	Cwd   string
	Home  string
	GOOS  string
	Mode  Mode
	// Managed are the permission settings of the organisation's managed settings.
	Managed Managed
}

// Managed are the permission settings of the organisation's managed settings. The zero value has no effect.
type Managed struct {
	// File is the managed settings file of the rules.
	File             string
	Allow, Ask, Deny []string
	// DefaultMode is the mode at start. The --permission-mode flag must agree with it.
	DefaultMode     Mode
	RecommendedMode Mode
	// RulesOnly ignores the rules of the user, project and local settings, and an approval never stores a rule.
	RulesOnly bool
	// NoBypass turns off acceptEdits, the mode that skips approval.
	NoBypass bool
	// Locked returns the error for a change to a managed key, such as "permissions.disableBypassPermissionsMode".
	// Nil uses a short error that names the key.
	Locked func(key string) error
}

// TrustStatus is the trust state of a folder.
type TrustStatus struct {
	Root    string // the folder that trust applies to (git root or cwd)
	Trusted bool
	Refused string // non-empty: trust cannot be given here, with the reason (for example the home folder)
}

// Engine makes permission decisions. It is safe for concurrent use.
type Engine struct {
	impl *engineImpl
}

// Load reads the settings files and returns an engine. Invalid settings return an error that names the file.
func Load(ctx context.Context, opts Options) (*Engine, error) { return load(ctx, opts) }

// Decide returns the decision for req. The grant is non-nil only when the decision is Allow. When ctx is cancelled,
// a command that needs a search for symbolic links gets Ask.
func (e *Engine) Decide(ctx context.Context, callID string, req Request) (Decision, *Grant) {
	return e.impl.decide(ctx, callID, req)
}

// Approve returns a grant after the user approved an Ask decision. s is the chosen suggestion, nil for "once".
// Approve refuses a Deny decision.
func (e *Engine) Approve(callID string, req Request, d Decision, s *Suggestion) (*Grant, error) {
	return e.impl.approve(callID, req, d, s)
}

// AddDir adds a working folder that the file tools (read, write, edit, glob and grep) treat as part of the project,
// for this session. Writes in it follow the same rules as writes in the project folder, and its protected files
// (.git, .nullify, CI and tool settings) still ask. The path must be a folder that exists, and it must not be the home
// folder, a folder that holds it, a top or system folder, a settings folder or a credential store. Shell commands
// still treat the folder as outside the project.
func (e *Engine) AddDir(path string) error { return e.impl.addDir(path) }

// Dirs returns the folders that AddDir added.
func (e *Engine) Dirs() []string { return e.impl.dirs() }

// SkipSessionPrompts permits local commands and edits under the managed policy for this session.
func (e *Engine) SkipSessionPrompts() {
	e.impl.mu.Lock()
	defer e.impl.mu.Unlock()
	managed := e.impl.opts.Managed
	if !managed.NoBypass && !managed.RulesOnly && managed.DefaultMode == "" {
		e.impl.skipPermissions = true
	}
}

// Mode returns the current mode.
func (e *Engine) Mode() Mode { return e.impl.mode() }

// NextMode returns the mode that shift+tab selects after the current mode. It skips acceptEdits when the managed
// settings turn it off.
func (e *Engine) NextMode() Mode { return e.impl.nextMode() }

// SetMode changes the mode. It ignores acceptEdits when the managed settings turn it off.
func (e *Engine) SetMode(m Mode) { e.impl.setMode(m) }

// Notices returns messages for the user from the load of the settings, such as a mode in a settings file that the
// organisation does not allow.
func (e *Engine) Notices() []string { return append([]string(nil), e.impl.notices...) }

// BeginTurn resets per-turn state, such as the search for symbolic links. The suspension of an allow rule after an
// auto-approved edit stays until the user approves a command that the rule matches.
func (e *Engine) BeginTurn() { e.impl.beginTurn() }

// AddRule stores a rule in the given scope.
func (e *Engine) AddRule(scope Scope, b Behavior, r Rule) error { return e.impl.addRule(scope, b, r) }

// Rules lists every rule with its source.
func (e *Engine) Rules() []RuleEntry { return e.impl.rules() }

// CheckTrust reports the trust state of dir.
func CheckTrust(home, dir string) (TrustStatus, error) { return checkTrust(home, dir) }

// Trust records that the user trusts the root of dir.
func Trust(home, dir string) error { return trust(home, dir) }
