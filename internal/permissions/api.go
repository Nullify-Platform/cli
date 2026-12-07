// Package permissions decides whether a local tool call may run: allow, ask the user, or deny. It owns permission
// modes, allow/ask/deny rules from settings files and workspace trust.
//
// CONTRACT FILE: the types and signatures below are shared by the local tools lane and the TUI lane. The local tools
// lane implements the bodies and may add unexported code and new files, but must not change these exported
// signatures without telling the coordinator.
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
// shell.
type ToolKind int

const (
	ToolRead ToolKind = iota
	ToolEdit
	ToolBash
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
}

// Grant lets one prepared call run. Only Engine creates a Grant.
type Grant struct {
	callID string
	req    Request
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
	Cwd  string
	Home string
	GOOS string
	Mode Mode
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

// Decide returns the decision for req. The grant is non-nil only when the decision is Allow.
func (e *Engine) Decide(callID string, req Request) (Decision, *Grant) {
	return e.impl.decide(callID, req)
}

// Approve returns a grant after the user approved an Ask decision. s is the chosen suggestion, nil for "once".
// Approve refuses a Deny decision.
func (e *Engine) Approve(callID string, req Request, d Decision, s *Suggestion) (*Grant, error) {
	return e.impl.approve(callID, req, d, s)
}

// Mode returns the current mode.
func (e *Engine) Mode() Mode { return e.impl.mode() }

// SetMode changes the mode.
func (e *Engine) SetMode(m Mode) { e.impl.setMode(m) }

// BeginTurn resets per-turn state, such as the suspension of allow rules after auto-approved edits.
func (e *Engine) BeginTurn() { e.impl.beginTurn() }

// AddRule stores a rule in the given scope.
func (e *Engine) AddRule(scope Scope, b Behavior, r Rule) error { return e.impl.addRule(scope, b, r) }

// Rules lists every rule with its source.
func (e *Engine) Rules() []RuleEntry { return e.impl.rules() }

// CheckTrust reports the trust state of dir.
func CheckTrust(home, dir string) (TrustStatus, error) { return checkTrust(home, dir) }

// Trust records that the user trusts the root of dir.
func Trust(home, dir string) error { return trust(home, dir) }
