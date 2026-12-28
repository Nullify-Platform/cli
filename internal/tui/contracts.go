package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/output"
)

// ExternalCommand is a slash command that another package provides.
type ExternalCommand struct {
	Name, Usage, Description string
	HomeLabel                string
	Aliases                  []string
	// Acts is set for a command that changes something, such as an account. Enter on a part of its name only fills
	// the name.
	Acts bool
	Run  func(ctx context.Context, args string) (CommandResult, error)
	// Live replaces Run for a command that collects its result from several sources. Each update shows the text so
	// far, in place of the text before. The result replaces the last update.
	Live func(ctx context.Context, args string, update func(text string)) (CommandResult, error)
}

// CommandResult is the output of an ExternalCommand: text to print, a proposal that needs approval, or both.
type CommandResult struct {
	Work     *output.WorkPage
	Posture  string
	Text     string
	Proposal *Proposal
	// SwitchOptions replaces the active session and options when an external command switches backends live.
	SwitchOptions *Options
}

// Proposal is a change that the user must approve before it is applied (for example an autofix patch or a ticket).
type Proposal struct {
	// Title is the question of the approval panel, for example "Apply the fix for <finding title>".
	Title string
	// Summary says what will happen, in plain text.
	Summary string
	// Diff is a unified diff. It may be empty, for example for a ticket.
	Diff string
	// Apply runs only after the user approves. It returns the text to print.
	Apply func(ctx context.Context) (string, error)
}

// PromptHooks runs the user's hooks around a prompt.
type PromptHooks interface {
	// UserPromptSubmit runs before a prompt is sent. Block stops the prompt and shows Reason. Context is extra text
	// to add to the prompt.
	UserPromptSubmit(ctx context.Context, prompt string) (HookResult, error)
	// Stop runs when a reply ends.
	Stop(ctx context.Context, chatID string) (HookResult, error)
}

// HookResult is the result of a hook.
type HookResult struct {
	Block   bool
	Reason  string
	Context string
	// Notices are messages for the user, such as a hook that failed or a project hook that is not approved.
	Notices []string
}

// CheckpointStore holds the checkpoints of the files that the agent changed in this session.
type CheckpointStore interface {
	// List returns the checkpoints, the newest first.
	List() []Checkpoint
	// Restore restores the files to their state before checkpoint id and returns the restored paths. Without force,
	// it returns a *RestoreConflictError when a file changed after the agent wrote it, and changes nothing.
	Restore(ctx context.Context, id string, force bool) ([]string, error)
	// Changed returns the files that the agent changed in this session.
	Changed() []string
}

// RestoreConflictError is returned by CheckpointStore.Restore without force when files changed after the agent wrote
// them. Paths are those files.
type RestoreConflictError struct {
	Paths []string
}

func (e *RestoreConflictError) Error() string {
	return fmt.Sprintf("these files changed after Nullify wrote them: %s", strings.Join(e.Paths, ", "))
}

// Checkpoint is the state of some files before a change.
type Checkpoint struct {
	ID    string
	Time  time.Time
	Label string
	Paths []string
}

// DoctorCheck is the result of one check of /doctor.
type DoctorCheck struct {
	Name   string
	OK     bool
	Detail string
}

// IDEBridge is the connection to a Nullify editor extension, see docs/ide-protocol.md. It is safe for concurrent use.
type IDEBridge interface {
	// Connect finds the editor and connects to it. target is empty or the port that the user gave to /ide. It returns
	// a line that names the editor, or an error that says why no editor matches.
	Connect(ctx context.Context, target string) (string, error)
	// List returns a text that lists the editors and why each one can or cannot connect.
	List() (string, error)
	// Close closes the connection. It does nothing when there is none.
	Close() error
	// Connected reports whether an editor is connected.
	Connected() bool
	// Context returns the active file and the selection of the editor. A selection that may hold a secret is withheld.
	Context(ctx context.Context) (IDEContext, error)
	// Diagnostics returns the problems that the editor shows for paths, or for all open files when paths is empty.
	Diagnostics(ctx context.Context, paths []string) ([]IDEDiagnostic, error)
	// CanOpenDiff reports whether the connected editor can show the proposed change of a file of size bytes.
	CanOpenDiff(size int) bool
	// OpenDiff shows a proposed change of path in the editor and waits until the user accepts or rejects it. original
	// is nil for a new file. It returns whether the user accepted it and the final content. When ctx ends first, the
	// editor closes the diff.
	OpenDiff(ctx context.Context, path string, original *string, proposed, title string) (accepted bool, content string, err error)
	// Selection returns a short label of the editor selection for the status line, such as "db.js:6-10 selected", or
	// "".
	Selection() string
	// WaitChange waits until the selection changes. It returns an error when the connection ends or ctx ends.
	WaitChange(ctx context.Context) error
}

// IDEContext is the active file and the selection of the editor.
type IDEContext struct {
	ActiveFile string
	// SelectionPath and Selection are the file and the text of the selection. Selection is "" when Withheld is set.
	SelectionPath string
	Selection     string
	// StartLine and EndLine are the lines of the selection, counted from 1. They are 0 when nothing is selected.
	StartLine, EndLine int
	// Truncated is set when the editor cut the selection.
	Truncated bool
	// Withheld says why the selection text is not sent, or is "".
	Withheld string
	// Note says that the context is one the editor reported earlier and may be out of date, or is "".
	Note string
}

// IDEDiagnostic is one problem that the editor shows.
type IDEDiagnostic struct {
	Path     string
	Line     int
	Severity string
	Message  string
	Source   string
}

// BudgetStatus describes the authenticated user's personal AI spend and limits for the status bar and Home dashboard.
type BudgetStatus struct {
	DailySpentMicrocredits   int64
	DailyLimitMicrocredits   int64
	MonthlySpentMicrocredits int64
	MonthlyLimitMicrocredits int64
	SoftWarning              bool
	HardBlocked              bool
	// Label overrides the formatted short status-bar indicator when non-empty.
	Label string
}

// FormatShort returns a compact status bar summary such as "AI 4.2/25 credits" or "AI LIMIT".
func (b BudgetStatus) FormatShort() string {
	if b.Label != "" {
		return b.Label
	}
	if b.HardBlocked {
		return "AI LIMIT"
	}
	if b.DailyLimitMicrocredits > 0 {
		pct := int((b.DailySpentMicrocredits * 100) / b.DailyLimitMicrocredits)
		out := fmt.Sprintf("AI %s/%s credits (%d%%)", output.CreditAmount(b.DailySpentMicrocredits), output.CreditAmount(b.DailyLimitMicrocredits), pct)
		if b.SoftWarning {
			return out + " !"
		}
		return out
	}
	if b.MonthlyLimitMicrocredits > 0 {
		pct := int((b.MonthlySpentMicrocredits * 100) / b.MonthlyLimitMicrocredits)
		out := fmt.Sprintf("AI %s/%s credits/mo (%d%%)", output.CreditAmount(b.MonthlySpentMicrocredits), output.CreditAmount(b.MonthlyLimitMicrocredits), pct)
		if b.SoftWarning {
			return out + " !"
		}
		return out
	}
	if b.DailySpentMicrocredits > 0 {
		return "AI " + output.Credits(b.DailySpentMicrocredits) + " today"
	}
	return ""
}

// FormatMeter renders a compact bar meter for the Home dashboard.
func (b BudgetStatus) FormatMeter() string {
	spent, limit, period := b.DailySpentMicrocredits, b.DailyLimitMicrocredits, "daily"
	if limit <= 0 && b.MonthlyLimitMicrocredits > 0 {
		spent, limit, period = b.MonthlySpentMicrocredits, b.MonthlyLimitMicrocredits, "monthly"
	}
	if limit <= 0 {
		return b.FormatShort()
	}
	pct := min(100, max(0, int((spent*100)/limit)))
	filled := (pct + 5) / 10
	bar := strings.Repeat("█", filled) + strings.Repeat("░", 10-filled)
	status := ""
	switch {
	case b.HardBlocked:
		status = " · limit reached"
	case b.SoftWarning:
		status = " · warning"
	}
	return fmt.Sprintf("[%s] %s/%s credits %s (%d%%)%s", bar, output.CreditAmount(spent), output.CreditAmount(limit), period, pct, status)
}

// HomeSection is a persona-scoped dashboard row shown in the Home view (F3).
type HomeSection struct {
	Command string
	Label   string
	Summary string
}
