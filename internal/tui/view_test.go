package tui

import (
	"context"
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

type localFixture int

const (
	localOff localFixture = iota
	localTrusted
	localUntrusted
)

func viewOptions(t *testing.T, local localFixture, mode permissions.Mode) Options {
	var ticks time.Duration
	opts := Options{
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
	if local == localOff {
		return opts
	}

	dir := t.TempDir()
	engine, err := permissions.Load(context.Background(), permissions.Options{Root: dir, Cwd: dir, Home: t.TempDir(), GOOS: "linux", Mode: mode})
	require.ErrorIs(t, err, nil)
	env := localtools.Env{Root: dir, Cwd: dir, Home: t.TempDir(), OS: "linux", Arch: "amd64"}
	opts.Local = LocalTools{Runner: localtools.NewExecutor(engine, env), Engine: engine}
	if local == localUntrusted {
		opts.Local.TrustRoot = "/work/payments"
		opts.Local.Trust = func() error { return nil }
	}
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
			{Label: "allow all edits during this session", Mode: permissions.ModeAcceptEdits},
			{Label: "don't ask again for: go test *", RunsCode: true},
		},
	},
}

func TestView(t *testing.T) {
	tests := []struct {
		name  string
		local localFixture
		mode  permissions.Mode
		msgs  []tea.Msg
	}{
		{name: "chat only", local: localOff},
		{name: "ask mode", local: localTrusted, mode: permissions.ModeDefault},
		{name: "accept edits mode", local: localTrusted, mode: permissions.ModeAcceptEdits},
		{name: "plan mode", local: localTrusted, mode: permissions.ModePlan},
		{name: "trust question", local: localUntrusted},
		{name: "edit approval", local: localTrusted, msgs: []tea.Msg{askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)}}},
		{
			name:  "edit approval with feedback",
			local: localTrusted,
			msgs: []tea.Msg{
				askMsg{prompt: editPrompt, reply: make(chan localtools.Answer, 1)},
				tea.KeyPressMsg{Code: tea.KeyTab},
			},
		},
		{name: "shortcuts", local: localTrusted, msgs: []tea.Msg{tea.KeyPressMsg{Code: '?', Text: "?"}}},
		{name: "help", local: localOff, msgs: []tea.Msg{tea.PasteMsg{Content: "/help"}, tea.KeyPressMsg{Code: tea.KeyEnter}}},
		{name: "slash completion", local: localOff, msgs: []tea.Msg{tea.KeyPressMsg{Code: '/', Text: "/"}, tea.KeyPressMsg{Code: 'r', Text: "r"}}},
		{
			name:  "server approval",
			local: localOff,
			msgs: []tea.Msg{approvalsMsg{actions: []chat.ChatAction{
				{ActionID: "a1", DisplayName: "Create Jira ticket", Description: "Open SEC ticket for the SQL injection", Severity: "medium"},
				{ActionID: "a2", DisplayName: "Close finding"},
			}}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m tea.Model = newModel(viewOptions(t, tt.local, tt.mode), &backgroundWork{})
			m, _ = m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
			for _, msg := range tt.msgs {
				m, _ = m.Update(msg)
			}

			golden.RequireEqual(t, m.View().Content)
		})
	}
}
