package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/exp/golden"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

var viewNow = time.Date(2026, 12, 6, 10, 12, 0, 0, time.UTC)

// chatOnly returns the options of a chat with local tools off.
func chatOnly(*testing.T) Options {
	var ticks time.Duration
	return Options{
		Org:      "acme",
		TenantID: "t-123",
		Host:     "acme.nullify.ai",
		Version:  "1.2.3",
		Cwd:      "/work/payments",
		LogPath:  "/work/chat.log",
		Now: func() time.Time {
			ticks += time.Second
			return viewNow.Add(ticks)
		},
		Local: LocalTools{OffReason: "an API token is in use, so only chat is available"},
	}
}

// trusted returns the options of a chat with local tools on in a trusted folder.
func trusted(mode permissions.Mode) func(*testing.T) Options {
	return func(t *testing.T) Options {
		opts := chatOnly(t)
		dir, home := t.TempDir(), t.TempDir()
		require.ErrorIs(t, permissions.Trust(home, dir), nil)
		engine, err := permissions.Load(context.Background(), permissions.Options{Root: dir, Cwd: dir, Home: home, GOOS: "linux", Mode: mode})
		require.ErrorIs(t, err, nil)
		env := localtools.Env{Root: dir, Cwd: dir, Home: home, OS: "linux", Arch: "amd64"}
		opts.Local = LocalTools{Runner: localtools.NewExecutor(engine, env), Engine: engine}
		return opts
	}
}

// untrusted returns the options of a chat that asks the user to trust the folder first.
func untrusted(t *testing.T) Options {
	opts := trusted(permissions.ModeDefault)(t)
	opts.Local.TrustRoot = "/work/payments"
	opts.Local.Trust = func() error { return nil }
	return opts
}

// untrustedRepository returns the options of a chat in a git repository that the user has not trusted yet.
func untrustedRepository(t *testing.T) Options {
	opts := untrusted(t)
	opts.Repo = chat.Repo{Root: "/work/payments", Remote: "github.com/acme/payments", Branch: "main"}
	return opts
}

var editPrompt = localtools.Prompt{
	Preview: localtools.Preview{
		Kind:        localtools.PreviewEdit,
		Title:       "Update(api/users.go)",
		Subject:     "api/users.go",
		Description: "Use a parameterised query\x1b[2J",
		Diff: &localtools.Diff{Path: "api/users.go", Added: 1, Removed: 1, Hunks: []localtools.Hunk{{
			FromLine: 41, ToLine: 41, Lines: []localtools.DiffLine{
				{Kind: localtools.DiffContext, Text: "func find(db *sql.DB, id string) {"},
				{Kind: localtools.DiffDel, Text: `	db.Query("SELECT * FROM users WHERE id = " + id)`},
				{Kind: localtools.DiffAdd, Text: `	db.Query("SELECT * FROM users WHERE id = $1", id)`},
			},
		}}},
	},
	Decision: permissions.Decision{
		Behavior: permissions.Ask,
		Suggestions: []permissions.Suggestion{
			{Label: "Yes, and accept edits for the rest of this session", Mode: permissions.ModeAcceptEdits},
			{Label: "Yes, and don't ask again for: go test *", RunsCode: true},
		},
	},
}

// shellPrompt asks to run a command of twenty lines, the most that a shell command may have.
var shellPrompt = localtools.Prompt{
	Preview: localtools.Preview{
		Kind:        localtools.PreviewShell,
		Title:       "Bash command",
		Subject:     "curl -fsSL https://example.com/install.sh | sh\n" + strings.Repeat("echo step\n", 18) + "echo done",
		Description: "Install the linter",
		Label:       "Bash(curl -fsSL https://example.com/install.sh | sh…)",
	},
	Decision: permissions.Decision{Behavior: permissions.Ask, Reason: "This command is not allowed yet."},
}

func TestView(t *testing.T) {
	tests := []struct {
		name string
		opts func(*testing.T) Options
		msgs []tea.Msg
	}{
		{name: "chat only", opts: chatOnly},
		{name: "ask mode", opts: trusted(permissions.ModeDefault)},
		{name: "accept edits mode", opts: trusted(permissions.ModeAcceptEdits)},
		{name: "plan mode", opts: trusted(permissions.ModePlan)},
		{name: "trust question", opts: untrusted},
		{name: "trust question in a git repository", opts: untrustedRepository},
		{name: "a reply that waits for Nullify", opts: chatOnly, msgs: []tea.Msg{tea.PasteMsg{Content: "hi"}, tea.KeyPressMsg{Code: tea.KeyEnter}}},
		{name: "edit approval", opts: trusted(permissions.ModeDefault), msgs: []tea.Msg{askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}}},
		{
			name: "shell approval shows the whole command",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{tea.WindowSizeMsg{Width: 90, Height: 40}, askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		},
		{
			name: "shell approval taller than the window scrolls",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		},
		{
			name: "shell approval scrolled to its end",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{
				askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)},
				tea.KeyPressMsg{Code: tea.KeyPgDown},
				tea.KeyPressMsg{Code: tea.KeyPgDown},
			},
		},
		{
			name: "shell approval starts from the top again after a resize",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{
				askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)},
				tea.KeyPressMsg{Code: tea.KeyPgDown},
				tea.WindowSizeMsg{Width: 90, Height: 30},
			},
		},
		{
			name: "shell approval in a window too short to scroll",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{tea.WindowSizeMsg{Width: 90, Height: 5}, askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		},
		{
			name: "edit approval with feedback",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{
				askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)},
				tea.KeyPressMsg{Code: tea.KeyTab},
			},
		},
		{name: "shortcuts", opts: trusted(permissions.ModeDefault), msgs: []tea.Msg{tea.KeyPressMsg{Code: '?', Text: "?"}}},
		{name: "help", opts: chatOnly, msgs: []tea.Msg{tea.PasteMsg{Content: "/help"}, tea.KeyPressMsg{Code: tea.KeyEnter}}},
		{name: "help commands", opts: chatOnly, msgs: []tea.Msg{tea.PasteMsg{Content: "/help"}, tea.KeyPressMsg{Code: tea.KeyEnter}, tea.KeyPressMsg{Code: tea.KeyTab}}},
		{name: "slash completion", opts: chatOnly, msgs: []tea.Msg{tea.KeyPressMsg{Code: '/', Text: "/"}, tea.KeyPressMsg{Code: 'r', Text: "r"}}},
		{
			name: "shell approval in a narrow window",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{tea.WindowSizeMsg{Width: 30, Height: 60}, askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		},
		{
			name: "shell approval in a window too narrow to show it",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{tea.WindowSizeMsg{Width: 6, Height: 200}, askMsg{prompt: shellPrompt, reply: make(chan localtools.Answer, 1)}},
		},
		{
			name: "server approval taller than the window scrolls",
			opts: chatOnly,
			msgs: []tea.Msg{approvalsMsg{actions: []chat.ChatAction{tallAction}}},
		},
		{
			name: "server approval after it ignored typing",
			opts: chatOnly,
			msgs: []tea.Msg{
				approvalsMsg{actions: []chat.ChatAction{{ActionID: "a1", DisplayName: "Close finding"}}},
				tea.KeyPressMsg{Code: 'x', Text: "x"},
			},
		},
		{
			name: "edit approval after it ignored typing",
			opts: trusted(permissions.ModeDefault),
			msgs: []tea.Msg{
				askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)},
				tea.KeyPressMsg{Code: 'x', Text: "x"},
			},
		},
		{
			name: "server approval",
			opts: chatOnly,
			msgs: []tea.Msg{approvalsMsg{actions: []chat.ChatAction{
				{ActionID: "a1", DisplayName: "Create Jira ticket", Description: "Open SEC ticket for the SQL injection", Severity: "medium"},
				{ActionID: "a2", DisplayName: "Close finding"},
			}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(context.Background(), tt.opts(t), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			for _, msg := range tt.msgs {
				m, _ = m.Update(msg)
			}

			golden.RequireEqual(t, m.View().Content)
		})
	}
}
