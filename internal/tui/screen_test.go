package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/permissions"
)

func TestTrustDuringConnection(t *testing.T) {
	for _, tt := range []struct {
		name, key      string
		changed, allow bool
	}{
		{name: "accepted", key: "1", allow: true},
		{name: "declined", key: "2"},
		{name: "directory changed", key: "1", changed: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ready := untrustedRepository(t)
			saved := false
			ready.Local.Trust = func() error { saved = true; return nil }
			opts := Options{Repo: ready.Repo, Local: LocalTools{TrustRoot: ready.Local.TrustRoot}, Connect: func(context.Context) (Options, error) { return ready, nil }}
			m, c := newTestModel(t, opts)
			require.True(t, m.View().AltScreen)
			require.Contains(t, m.View().Content, "Do you trust")
			require.NotContains(t, m.View().Content, "Connecting")
			require.NotContains(t, m.View().Content, "● connected")
			c.now = c.now.Add(time.Second)
			m, _ = m.Update(tea.KeyPressMsg{Code: rune(tt.key[0]), Text: tt.key})
			require.False(t, saved)
			require.Nil(t, m.(model).trust)
			require.False(t, m.(model).localOn)
			if tt.changed {
				ready.Local.TrustRoot = "/other"
			}
			m, _ = m.Update(m.Init()())
			require.Equal(t, tt.allow, saved)
			require.Equal(t, tt.allow, m.(model).localOn)
			require.Equal(t, tt.changed, m.(model).trust != nil)
		})
	}
}

func TestFullScreenTranscript(t *testing.T) {
	opts := chatOnly(t)
	opts.History = []chat.HistoryMessage{{Body: "earlier prompt"}, {Body: "earlier answer", IsNullify: true}}
	m, _ := newTestModel(t, opts)
	require.Contains(t, m.View().Content, "earlier prompt")
	require.Contains(t, m.View().Content, "earlier answer")
	for i := range 120 {
		m, _ = m.Update(m.(model).println(fmt.Sprintf("row %03d", i))())
	}
	for _, size := range []tea.WindowSizeMsg{{Width: 245, Height: 68}, {Width: 65, Height: 15}, {Width: 90, Height: 24}} {
		m, _ = m.Update(size)
		view := m.View()
		require.True(t, view.AltScreen)
		rows := strings.Split(view.Content, "\n")
		require.Len(t, rows, size.Height)
		for _, line := range rows {
			require.LessOrEqual(t, ansi.StringWidth(line), size.Width)
		}
		require.Contains(t, rows[size.Height-1], "connected")
		require.Contains(t, view.Content, "row 119")
		m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgUp})
		require.NotContains(t, m.View().Content, "row 119")
		m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
		require.Contains(t, m.View().Content, "row 119")
	}
	m, _ = m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelUp})
	require.NotContains(t, m.View().Content, "row 119")
	m, _ = m.Update(reopenedMsg{session: quietSession("new")})
	require.NotContains(t, m.View().Content, "row 118")
	require.Empty(t, m.(model).scrollback.lines)
}

func TestTrustNeedsVisibleChoices(t *testing.T) {
	opts := untrustedRepository(t)
	m, c := newTestModel(t, opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 40, Height: 7})
	require.Contains(t, m.View().Content, "Enlarge")
	c.now = c.now.Add(time.Second)
	m, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.False(t, m.(model).localOn)
	require.NotNil(t, m.(model).trust)
}

func TestNarrowTerminalShowsMode(t *testing.T) {
	opts := trusted(permissions.ModeDefault)(t)
	opts.Repo = chat.Repo{Remote: "github.com/acme/project", Branch: strings.Repeat("a", 90)}
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 70, Height: 20})
	require.Contains(t, m.View().Content, "ask before edits and commands")
}

func TestOpeningFailure(t *testing.T) {
	opts := Options{Connect: func(context.Context) (Options, error) { return Options{}, context.DeadlineExceeded }}
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(m.Init()())
	require.ErrorIs(t, m.(model).openErr, context.DeadlineExceeded)
	require.True(t, m.(model).quitting)
}

func TestPostureTimeout(t *testing.T) {
	opts := chatOnly(t)
	opts.StatusLine = func(context.Context) (string, error) { return "", context.DeadlineExceeded }
	m, _ := newTestModel(t, opts)
	m, _ = m.Update(m.(model).refreshStatus()())
	require.Contains(t, m.View().Content, "posture timed out · /posture to retry")
}

func TestComposeBeforeConnection(t *testing.T) {
	session := quietSession("connected")
	ready := chatOnly(t)
	ready.Session = session
	wait := make(chan struct{})
	started := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := Options{Cwd: ready.Cwd, Connect: func(ctx context.Context) (Options, error) {
		close(started)
		select {
		case <-wait:
			return ready, nil
		case <-ctx.Done():
			return Options{}, ctx.Err()
		}
	}}
	var m tea.Model = newModel(ctx, opts, &backgroundWork{})
	require.Contains(t, m.View().Content, "❯")
	result := make(chan tea.Msg, 1)
	connect := m.Init()
	go func() { result <- connect() }()
	<-started
	m, _ = update(m, tea.WindowSizeMsg{Width: 80, Height: 24})
	for _, text := range []string{"Connecting", "Loading", "connected", "local tools off"} {
		require.NotContains(t, m.View().Content, text)
	}
	m, _ = update(m, typeLine("first")...)
	m, _ = update(m, typeLine("second")...)
	m, _ = update(m, tea.PasteMsg{Content: "ac"}, tea.KeyPressMsg{Code: tea.KeyLeft}, tea.KeyPressMsg{Code: 'b', Text: "b"})
	require.Contains(t, m.View().Content, "queued: first")
	require.Equal(t, "abc", m.(model).input.Value())
	require.Empty(t, sentTexts(session))

	close(wait)
	m, _ = update(m, <-result)
	require.Equal(t, []string{"first"}, sentTexts(session))
	m, _ = update(m, tea.KeyPressMsg{Code: 'x', Text: "x"})
	require.Equal(t, "abxc", m.(model).input.Value())
	m, _ = update(m, finish(m, session))
	require.Equal(t, []string{"first", "second"}, sentTexts(session))
	require.Equal(t, "abxc", m.(model).input.Value())
}

func TestOpeningPromptDoesNotWaitForHomeOrPosture(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	session := newStubSession("connected")
	ready := chatOnly(t)
	ready.Now = time.Now
	ready.Session = session
	started := make(chan struct{}, 2)
	ready.StatusLine = func(ctx context.Context) (string, error) {
		started <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	}
	ready.Commands = []ExternalCommand{{
		Name: "tickets", HomeLabel: "Tickets",
		Run: func(ctx context.Context, _ string) (CommandResult, error) {
			started <- struct{}{}
			<-ctx.Done()
			return CommandResult{}, ctx.Err()
		},
	}}

	opening := newModel(ctx, Options{Connect: func(context.Context) (Options, error) { return ready, nil }}, &backgroundWork{})
	m, _ := update(opening, typeLine("first")...)
	program := tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(nil), tea.WithoutRenderer())
	done := make(chan error, 1)
	go func() {
		_, err := program.Run()
		done <- err
	}()
	defer func() {
		cancel()
		err := <-done
		close(session.events)
		require.ErrorIs(t, err, tea.ErrProgramKilled)
	}()

	require.Eventually(t, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return len(started) == 2 && len(session.sent) > 0
	}, 2*time.Second, 10*time.Millisecond)
	session.mu.Lock()
	defer session.mu.Unlock()
	require.Equal(t, []string{"first"}, sentTexts(session))
}

func TestOpeningQueueWaitsForTrust(t *testing.T) {
	ready := untrustedRepository(t)
	session := quietSession("trusted")
	ready.Session = session
	m, _ := newTestModel(t, Options{Connect: func(context.Context) (Options, error) { return ready, nil }})
	m, _ = update(m, typeLine("review")...)
	m, _ = update(m, m.Init()())
	require.NotNil(t, m.(model).trust)
	require.Empty(t, sentTexts(session))
	m, _ = update(m, tea.PasteMsg{Content: "unexpected"})
	require.Empty(t, m.(model).input.Value())
}

type questioningSession struct{ agentStub }

func (questioningSession) AwaitingAnswer() bool { return true }

func TestResumeWaitsForAnswer(t *testing.T) {
	session := quietSession("resumed")
	ready := chatOnly(t)
	ready.Session = questioningSession{agentStub{session}}
	ready.API = &stubAPI{}
	ready.Resumed = true
	m, _ := newTestModel(t, Options{Connect: func(context.Context) (Options, error) { return ready, nil }})
	connect := m.Init()
	m, _ = update(m, typeLine("summarize failures")...)
	m, _ = update(m, typeLine("check tests")...)
	m, _ = update(m, tea.PasteMsg{Content: "draft"})
	m, _ = update(m, connect())
	require.Empty(t, sentTexts(session))
	require.Empty(t, m.(model).queue)
	require.Equal(t, "summarize failures\ncheck tests\ndraft", m.(model).input.Value())
	require.Contains(t, m.View().Content, "waiting for an answer")
	update(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Equal(t, []string{"summarize failures\ncheck tests\ndraft"}, sentTexts(session))
}

func TestOpeningRetry(t *testing.T) {
	session := quietSession("retry")
	ready := chatOnly(t)
	ready.Session = session
	attempts := 0
	m, _ := newTestModel(t, Options{Connect: func(context.Context) (Options, error) {
		attempts++
		if attempts == 1 {
			return Options{}, context.DeadlineExceeded
		}
		return ready, nil
	}})
	m, _ = update(m, typeLine("first")...)
	m, _ = update(m, tea.PasteMsg{Content: "draft"}, m.Init()())
	require.False(t, m.(model).quitting)
	require.Contains(t, m.View().Content, "Ctrl+R retry")
	require.Contains(t, m.View().Content, "queued: first")
	require.Equal(t, "draft", m.(model).input.Value())
	require.Empty(t, sentTexts(session))
	m, retry := m.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	require.NotNil(t, retry)
	m, _ = update(m, retry())
	require.NoError(t, m.(model).openErr)
	require.Equal(t, []string{"first"}, sentTexts(session))
	require.Equal(t, "draft", m.(model).input.Value())
}
