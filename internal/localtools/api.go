// Package localtools runs the tools that the Nullify chat calls on the user's computer: read, write, edit, glob,
// grep and shell. Every call goes through the permissions engine.
package localtools

import (
	"context"
	"encoding/json"

	"github.com/nullify-platform/cli/internal/checkpoint"
	"github.com/nullify-platform/cli/internal/hooks"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
)

// Call is one decoded chat.localToolCall frame.
type Call struct {
	ID    string
	Name  string // bare client name, for example "read"
	Input json.RawMessage
}

// Definition is one tool declaration sent in sendMessage.localTools.
type Definition struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// Env describes the machine the tools run on.
type Env struct {
	Root string // trusted root
	Cwd  string
	Home string
	OS   string // runtime.GOOS
	Arch string // runtime.GOARCH
	// ReadOnly declares and runs only read, glob and grep. It is for 'nullify review', which the user names
	// explicitly: it runs in a folder that is not trusted and under an API token, because it can change nothing.
	ReadOnly bool
	// Selfhosted runs the actions of the selfhosted tool. Nil does not declare the tool.
	Selfhosted SelfhostedRunner
	// Browser runs the browser tools of a sandbox agent. Nil does not declare them.
	Browser Browser
	// ProcessHost, when set, returns the command that starts path with args under the process host of the session,
	// so that every shell command runs in the process tree of one session process. Nil starts commands directly.
	ProcessHost func(path string, args []string) (string, []string, error)
}

// Definitions returns the tools to declare for env. shell is not declared on Windows, and only read, glob and grep
// are declared when env.ReadOnly is set.
func Definitions(env Env) []Definition { return definitions(env) }

// Asker asks the user to approve a call. The TUI implements it.
type Asker interface {
	Ask(ctx context.Context, p Prompt) (Answer, error)
}

// Prompt is what the TUI shows in an approval panel.
type Prompt struct {
	Preview  Preview
	Decision permissions.Decision
	// Change is the file content before and after a write or edit, so the user can review it in an editor. It is nil
	// for other calls.
	Change *Change
}

// Change is a proposed write or edit of the file at Path, an absolute path. Original is nil for a new file.
type Change struct {
	Path     string
	Original *string
	Proposed string
}

// Answer is the user's reply to a Prompt.
type Answer struct {
	Allow      bool
	Suggestion *permissions.Suggestion // nil: approve once
	Feedback   string                  // text the user typed with "Tab to amend"; sent to the model on a refusal
	// Content is the file content that the user accepted in the editor, for a Prompt with a Change. nil: the
	// proposed content.
	Content *string
}

// PreviewKind selects how the TUI draws a preview.
type PreviewKind int

const (
	PreviewRead PreviewKind = iota
	PreviewWrite
	PreviewEdit
	PreviewSearch
	PreviewShell
)

// Preview is a display-safe description of a call. Every string is already sanitised.
type Preview struct {
	Kind        PreviewKind
	Title       string // "Edit file", "Bash command", "Read file"
	Subject     string // display path or full command
	Description string // written by the model; the TUI labels it so
	Diff        *Diff  // edit and write
	Body        string // write to a new file, or plain text
	Label       string // transcript line, for example "Update(main.go)" or "Bash(go test ./...)"
}

// DiffLineKind is the kind of one diff line.
type DiffLineKind int

const (
	DiffContext DiffLineKind = iota
	DiffAdd
	DiffDel
)

// DiffLine is one line of a hunk.
type DiffLine struct {
	Kind DiffLineKind
	Text string
}

// Hunk is one unified diff hunk.
type Hunk struct {
	FromLine int
	ToLine   int
	Lines    []DiffLine
}

// Diff is a structured unified diff.
type Diff struct {
	Path    string
	Hunks   []Hunk
	Added   int
	Removed int
	// Omitted is the number of diff lines left out after the first diffMaxLines.
	Omitted int
}

// Outcome is the result kind posted to the server.
type Outcome string

const (
	OutcomeOK     Outcome = "ok"
	OutcomeError  Outcome = "error"
	OutcomeDenied Outcome = "denied"
)

// Result is the result of one call.
type Result struct {
	Output  string // sent to the model, bounded, with secrets withheld
	Outcome Outcome
	Summary string // one line for the transcript
	Ran     bool   // the tool ran on the user's computer; false when it was refused or invalid
	// Notices are messages for the user and not for the model, such as a hook that failed or an organisation with no
	// package policy.
	Notices []string

	notStarted bool // the tool was approved but could not start, so it did not run
}

// Executor validates and runs calls.
type Executor struct {
	impl *executorImpl
}

// NewExecutor returns an executor that decides with engine.
func NewExecutor(engine *permissions.Engine, env Env) *Executor { return newExecutor(engine, env) }

// Guards are the checks around the tools. A nil field turns its check off.
type Guards struct {
	Git         func(ctx context.Context, command, cwd string) (pkgpolicy.Gate, string)
	ShellLaunch func(context.Context, string) (string, []string, error)
	// Packages checks the packages of an install command and the dependencies that a write or edit adds to a
	// manifest against the organisation's package policy. A blocked package refuses the call; a package that could
	// not be checked makes the call ask the user.
	Packages *pkgpolicy.Checker
	// Hooks runs the PreToolUse and PostToolUse hooks of the user.
	Hooks *hooks.Runner
	// Checkpoints saves the content of a file before each write and edit.
	Checkpoints *checkpoint.Store
}

// SetGuards sets the checks around the tools. Call it before the first call.
func (x *Executor) SetGuards(g Guards) {
	x.impl.mu.Lock()
	defer x.impl.mu.Unlock()
	x.impl.guards = g
}

// SetProcessHost sets the process host that starts the shell commands. Call it before the first call.
func (x *Executor) SetProcessHost(host func(path string, args []string) (string, []string, error)) {
	x.impl.mu.Lock()
	defer x.impl.mu.Unlock()
	x.impl.env.ProcessHost = host
}

// BeginTurn starts a new chat turn: it clears the read ledger and the engine's per-turn state.
func (x *Executor) BeginTurn(requestID string) { x.impl.beginTurn(requestID) }

// Handle validates, decides, asks when needed and runs one call. The context deadline is the time left before the
// server stops waiting; Handle refuses to start a tool with less than five seconds left. progress receives display
// lines while a shell command runs; it may be nil. Secrets in the output are withheld, because the output goes to
// Nullify.
func (x *Executor) Handle(ctx context.Context, call Call, asker Asker, progress func(string)) Result {
	r := x.impl.handle(ctx, call, asker, progress)
	r.Output = sendableOutput(r.Output)
	return r
}

// RunUserCommand runs a command that the user typed after "!". It needs no approval, because the user typed it,
// and it does not run in an untrusted folder or in a read-only executor. Secrets in its output are withheld, as in
// the output of every tool, because the output goes to Nullify.
func (x *Executor) RunUserCommand(ctx context.Context, command string) Result {
	r := x.impl.runUserCommand(ctx, command)
	r.Output = sendableOutput(r.Output)
	return r
}

// ReadOnlyDefinitions returns the definitions of the read-only tools: read, glob and grep. A turn declares them when
// local tools are off, so that the server treats the turn as a turn with local tools; every call then gets OffResult.
func ReadOnlyDefinitions(env Env) []Definition {
	var out []Definition
	for _, d := range definitions(env) {
		if ReadOnlyTool(d.Name) {
			out = append(out, d)
		}
	}
	return out
}

// OffResult is the result of a call while local tools are off. Nothing runs and no file is read. reason says why the
// tools are off.
func OffResult(reason string) Result {
	return Result{
		Output:  "Local tools are off on the user's computer, so nothing ran: " + reason + ". Do not call local tools in this chat; answer without them.",
		Outcome: OutcomeDenied,
		Summary: "Not run: local tools are off",
	}
}
