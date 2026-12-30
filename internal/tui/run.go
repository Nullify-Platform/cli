// Package tui implements the full-screen terminal chat.
package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

// ChatSession is the live chat connection that the TUI uses. *chat.Session implements it.
type ChatSession interface {
	Events() <-chan chat.Event
	ChatID() string
	SendMessage(ctx context.Context, m chat.Message) error
	CancelTurn(ctx context.Context, requestID string) error
	Approve(ctx context.Context, actionID string) error
	Deny(ctx context.Context, actionID string) error
	// Reconnect drops the connection and connects again. It must not block.
	Reconnect()
	// ClockOffset returns how far the server clock is ahead of the local clock.
	ClockOffset() time.Duration
	// ClockMeasured reports whether ClockOffset was measured.
	ClockMeasured() bool
	Close()
}

// ChatAPI is the REST part of the chat that the TUI uses. *chat.REST implements it.
type ChatAPI interface {
	EnsureGeneral(ctx context.Context) (chat.General, error)
	NewChat(ctx context.Context) (string, error)
	SubmitResult(ctx context.Context, chatID, callID string, result chat.LocalToolResult) error
	ListSessions(ctx context.Context, limit int, nextToken string) ([]chat.SessionSummary, string, error)
	History(ctx context.Context, chatID string, pageSize int) ([]chat.HistoryMessage, error)
	HistoryPage(ctx context.Context, chatID string, page, pageSize int) ([]chat.HistoryMessage, bool, error)
	PendingActions(ctx context.Context, chatID string) ([]chat.ChatAction, error)
}

// SessionCatalog supplies all saved chats in one lookup. The picker filters them locally.
// Each update replaces the one before it, so the picker can show chats while a slow source has not answered. The
// channel closes after the last update, and when ctx ends.
type SessionCatalog interface {
	SessionCatalog(ctx context.Context) <-chan SessionUpdate
}

// SessionUpdate is the saved chats that a SessionCatalog knows at one time.
type SessionUpdate struct {
	Sessions []chat.SessionSummary
	// Notice names the sources that are missing from Sessions.
	Notice string
	Err    error
}

// ToolRunner runs local tool calls. *localtools.Executor implements it.
type ToolRunner interface {
	BeginTurn(requestID string)
	Handle(ctx context.Context, call localtools.Call, asker localtools.Asker, progress func(string)) localtools.Result
	RunUserCommand(ctx context.Context, command string) localtools.Result
}

// ModeEngine is the permission engine state that the TUI shows and changes. *permissions.Engine implements it.
type ModeEngine interface {
	Mode() permissions.Mode
	// NextMode returns the mode that shift+tab selects. It skips the modes that the organisation turned off.
	NextMode() permissions.Mode
	SetMode(m permissions.Mode)
	Rules() []permissions.RuleEntry
}

// LocalTools is the local tool setup of a session.
type LocalTools struct {
	// Runner and Engine are nil when local tools are off.
	Runner ToolRunner
	Engine ModeEngine
	// Declarations are the tools that each message declares.
	Declarations []chat.LocalToolDeclaration
	// OffReason says why local tools are off. It is empty when they are on or when Trust asks first.
	OffReason string
	// TrustRoot is set when the user must trust the folder before local tools turn on.
	TrustRoot string
	// Trust records the user's trust in TrustRoot.
	Trust func() error
}

// Options configures Run.
type Options struct {
	// Backend is empty for hosted chat, or the active external provider.
	Backend string
	// Connect opens the chat in the background while the user can review folder trust or type a prompt.
	Connect func(context.Context) (Options, error)
	History []chat.HistoryMessage
	Session ChatSession
	// Reopen opens a session on another chat, for /clear and /resume.
	Reopen func(ctx context.Context, chatID string) (ChatSession, error)
	API    ChatAPI
	Local  LocalTools
	// NewChats is set when the server can start a new chat, so /clear starts one.
	NewChats bool
	// ReviewMode is set when the server accepts review turns, see chat.ModeReview.
	ReviewMode bool
	Models     []chat.ModelOption
	ModelID    string
	// Reviewer prepares /review. Nil turns /review off.
	Reviewer Reviewer
	// LocalRepository is sent with every message. It is nil when the server does not run local tools or the folder
	// has no git remote.
	LocalRepository *chat.LocalRepository
	// Recent records the chats used in Folder, for /resume. It may be nil.
	Recent *chat.RecentChats
	// Folder is the repository root, or the working folder outside a repository.
	Folder string
	// Resumed is set when the session continues an earlier chat, which already has the project instructions.
	Resumed bool
	// Org and Host describe where the chat runs, for the header and /status.
	Org      string
	TenantID string
	Host     string
	Version  string
	Cwd      string
	Repo     chat.Repo
	OS       string
	Arch     string
	LogPath  string
	// Prompt is sent as the first message when it is not empty.
	Prompt string
	Color  bool
	Now    func() time.Time

	// StateDir is the folder of the user's Nullify files, normally ~/.nullify. The chat keeps the prompt history,
	// the TUI preferences and the user's custom commands there. Empty keeps the history in memory only and reads
	// no preferences or user commands, and the chat says so at start.
	StateDir string
	// Notices are problems found while the chat was set up, such as hooks that could not be read. The chat prints
	// them at start.
	Notices []string
	// Info are messages for the user from the setup of the chat that are not problems, such as git hooks that were
	// installed. The chat prints them at start.
	Info []string
	// Welcome replaces the text of the welcome box under the folder. Empty keeps the text about Nullify.
	Welcome string
	// Placeholder is the text that the empty input shows. Empty keeps the Nullify text.
	Placeholder string
	// ChatForModel returns the chat that a model chosen with /model needs, when the current chat cannot run it,
	// such as a model of another backend. Empty keeps the current chat. Nil keeps the current chat for every model.
	// The chat opens with Reopen, and API serves every chat id, so a backend that adds chats routes Reopen and API
	// by chat id. ModelID at start is not checked: it must be a model of Session.
	ChatForModel func(ctx context.Context, chatID, modelID string) (string, error)
	// Commands are the security slash commands.
	Commands []ExternalCommand
	// Hooks runs the user's UserPromptSubmit and Stop hooks. Nil runs no hooks.
	Hooks PromptHooks
	// Checkpoints are the checkpoints of the agent's edits, for /rewind and /diff. Nil turns /rewind off.
	Checkpoints CheckpointStore
	// AddDir lets the local tools use one more folder, for /add-dir. Nil turns /add-dir off.
	AddDir func(path string) error
	// StatusLine returns the security posture of the repository for the status line. Nil leaves it out.
	StatusLine func(ctx context.Context) (string, error)
	// Doctor runs the checks of /doctor. Nil turns /doctor off.
	Doctor func(ctx context.Context) []DoctorCheck
	// Usage returns the usage and cost of the chat since a time, for /usage and /cost. Nil turns them off.
	Usage func(ctx context.Context, chatID string, since time.Time) (string, error)
	// PersonaMode selects Developer ("dev"), Security Engineer ("sec"), or Workforce ("workforce") mode. Empty preserves the default view.
	PersonaMode auth.PersonaMode
	// UserType is the caller's canonical persona (security_leader, engineering_leader, security_engineer, software_engineer, employee).
	UserType string
	// LeadTeamIDs are the team IDs that the authenticated user leads.
	LeadTeamIDs []string
	// OnModeChange persists or reacts to /mode switches. When nil and StateDir is set, /mode writes config.json in StateDir.
	OnModeChange func(mode auth.PersonaMode) error
	// BudgetSummary is an optional pre-formatted personal AI budget string shown in the status bar and Home dashboard.
	BudgetSummary string
	// Budget fetches the authenticated user's personal AI spend and limits asynchronously. Nil disables polling.
	Budget func(ctx context.Context) (BudgetStatus, error)
	// HomeWidgets returns extra persona-scoped sections for the Home dashboard (F3), such as firewall status or override queues.
	HomeWidgets func(ctx context.Context, mode auth.PersonaMode) ([]HomeSection, error)
	// MaxRunningAgents overrides the concurrent local agent limit. Values <= 0 default to 16.
	MaxRunningAgents int
	// Fleet supplies remote daemon and cloud sandbox agents merged live into the Agent Fleet Rail and Fleet Overlay.
	Fleet FleetProvider
	// Assistant runs stateless top-level client agent turns via /assistant and /talk.
	Assistant AssistantRunner
	// IDE is the editor bridge, for /ide. Nil means no editor bridge.
	IDE IDEBridge
	// ConnectIDE connects to the editor when the chat starts, as /ide does.
	ConnectIDE bool
	// Input and Output are the terminal. Nil means the process's standard input and output.
	Input  io.Reader
	Output io.Writer
}

// AgentSession is a ChatSession whose agent runs its own tools and waits for each approval. For such a session the
// chat:
//   - opens each approval when it comes, not when the reply ends;
//   - lets a reply run longer than TurnLimit;
//   - does not stop the running reply when the user exits, because the agent keeps working without the chat;
//   - sends no project instructions, because the agent reads them itself;
//   - refuses /btw, because a side question would start another agent;
//   - does not say that the chat is "chat only" when local tools are off.
type AgentSession interface {
	ChatSession
	RunsOwnTools()
}

// TurnEnder is a ChatSession that ends each reply itself, when the agent ends, stops or sends nothing for too long. The
// chat lets such a reply run longer than TurnLimit.
type TurnEnder interface {
	ChatSession
	EndsTurns()
}

func isAgent(s ChatSession) bool {
	_, ok := s.(AgentSession)
	return ok
}

// Run runs the chat until the user exits. It closes the session.
func Run(ctx context.Context, opts Options) error {
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	shared := &backgroundWork{}
	m := newModel(ctx, opts, shared)

	programOpts := []tea.ProgramOption{tea.WithContext(ctx)}
	if !opts.Color {
		programOpts = append(programOpts, tea.WithColorProfile(colorprofile.Ascii))
	}
	if opts.Input != nil {
		programOpts = append(programOpts, tea.WithInput(opts.Input))
	}
	if opts.Output != nil {
		programOpts = append(programOpts, tea.WithOutput(opts.Output))
	}
	program := tea.NewProgram(m, programOpts...)
	shared.setSend(program.Send)

	final, err := program.Run()
	if fm, ok := final.(model); ok {
		fm.shutdown()
		if fm.openErr != nil {
			return fm.openErr
		}
	}
	cancel()
	shared.wait(5 * time.Second)

	if errors.Is(err, tea.ErrProgramKilled) && parent.Err() != nil {
		return nil
	}
	if err != nil {
		return fmt.Errorf("run chat: %w", err)
	}
	return nil
}

// backgroundWork holds what goroutines outside the bubbletea loop share with the model: the program's Send function and
// the running background work.
type backgroundWork struct {
	mu     sync.Mutex
	send   func(tea.Msg)
	closed bool
	work   sync.WaitGroup
}

func (r *backgroundWork) setSend(send func(tea.Msg)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.send = send
}

func (r *backgroundWork) post(msg tea.Msg) {
	r.mu.Lock()
	send, closed := r.send, r.closed
	r.mu.Unlock()
	if send != nil && !closed {
		send(msg)
	}
}

// track returns fn as a tea.Cmd that shutdown waits for. After shutdown starts, the command does nothing.
func (r *backgroundWork) track(fn func() tea.Msg) tea.Cmd {
	return func() tea.Msg {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return nil
		}
		r.work.Add(1)
		r.mu.Unlock()

		defer r.work.Done()
		return fn()
	}
}

// wait stops new background work and waits up to limit for the running work.
func (r *backgroundWork) wait(limit time.Duration) {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		r.work.Wait()
		close(done)
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}
