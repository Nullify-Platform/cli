package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

func TestResumeFilter(t *testing.T) {
	base, _ := newTestModel(t, chatOnly(t))
	m, _ := runResume(base.(model), "jek")
	v, _ := m.Update(sessionsMsg{
		SessionUpdate: SessionUpdate{Sessions: []chat.SessionSummary{
			{ID: "one", Title: "Project"},
			{ID: "two", Title: "Jekyll 東京"},
			{ID: "three", Title: "Jekyll"},
		}},
		picker: m.picker,
		here:   map[string]bool{"three": true},
		done:   true,
	})
	p := v.(model).picker
	require.Equal(t, "three", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	require.Equal(t, 1, p.selected)
	v, _ = v.Update(tea.PasteMsg{Content: "YLL\n東京"})
	require.Zero(t, p.selected)
	require.Len(t, p.sessions, 1)
	require.Equal(t, "two", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyBackspace})
	require.Equal(t, "jekYLL 東", p.query)
	v, _ = v.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	require.Contains(t, v.View().Content, "No matching chats on this page.")
	require.NotContains(t, v.View().Content, "Enter open")
	v, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Nil(t, cmd)
	v, _ = v.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	require.Len(t, p.sessions, 3)
	v, _ = v.Update(tea.PasteMsg{Content: "ONE"})
	require.Len(t, p.sessions, 1)
	require.Equal(t, "one", p.sessions[0].ID)
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Nil(t, v.(model).picker)
	require.Empty(t, v.(model).input.Value())
}

func TestResumeFilterDuringPageLoad(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	base, _ := newTestModel(t, opts)
	m, load := runResume(base.(model), "saved")
	v, _ := m.Update(load())
	v, load = v.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	v, _ = v.Update(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	v, cmd := v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	require.Nil(t, cmd)
	v, _ = v.Update(tea.PasteMsg{Content: "old"})
	v, _ = v.Update(load())
	require.Equal(t, "old", v.(model).picker.query)
	require.Contains(t, v.View().Content, "second page")
	require.Contains(t, v.View().Content, "page 2")
}

func TestResumeFiltersWhileItLoads(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	base, _ := newTestModel(t, opts)
	m, load := runResume(base.(model), "")
	v, _ := m.Update(tea.PasteMsg{Content: "saved 7"})
	v, _ = v.Update(load())
	require.Equal(t, []chat.SessionSummary{{ID: "7", Title: "saved 7"}}, v.(model).picker.sessions)
	require.Empty(t, v.(model).input.Value())
}

// liveCatalog sends the updates of the test.
type liveCatalog struct {
	stubAPI
	updates chan SessionUpdate
	lookup  context.Context
}

func (a *liveCatalog) SessionCatalog(ctx context.Context) <-chan SessionUpdate {
	a.lookup = ctx
	return a.updates
}

func TestResumeShowsTheChatsOfEachSourceAsItAnswers(t *testing.T) {
	down, home, enter := tea.KeyPressMsg{Code: tea.KeyDown}, tea.KeyPressMsg{Code: tea.KeyHome}, tea.KeyPressMsg{Code: tea.KeyEnter}
	tests := []struct {
		name       string
		keys       []tea.Msg
		wantFirst  string
		wantChosen string
	}{
		{name: "an untouched list highlights the newest chat", wantFirst: "❯ server chat", wantChosen: "server"},
		{name: "a first row that the user chose stays highlighted", keys: []tea.Msg{home}, wantFirst: "  server chat", wantChosen: "newer"},
		{name: "a highlighted chat stays highlighted", keys: []tea.Msg{down}, wantFirst: "  server chat", wantChosen: "older"},
		{name: "a chat that the user clicked stays highlighted", keys: []tea.Msg{tea.MouseClickMsg{X: 5, Y: 24, Button: tea.MouseLeft}}, wantFirst: "  server chat", wantChosen: "newer"},
		{name: "the filter stays", keys: []tea.Msg{tea.PasteMsg{Content: "older"}}, wantFirst: "❯ older chat", wantChosen: "older"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &liveCatalog{updates: make(chan SessionUpdate, 1)}
			opened := ""
			opts := chatOnly(t)
			opts.API = api
			opts.Reopen = func(_ context.Context, id string) (ChatSession, error) {
				opened = id
				return quietSession(id), nil
			}
			base, _ := newTestModel(t, opts)

			m, wait := runResume(base.(model), "")
			require.Contains(t, m.View().Content, "Saved chats")
			require.Contains(t, m.View().Content, "Loading saved chats…")
			api.updates <- SessionUpdate{Notice: "Waiting for server2, local"}
			v, wait := m.Update(wait())
			require.Contains(t, v.View().Content, "Loading saved chats…")
			require.Regexp(t, `Waiting for server2, local\s+│`, ansi.Strip(v.View().Content))

			api.updates <- SessionUpdate{Sessions: []chat.SessionSummary{{ID: "newer", Title: "newer chat"}, {ID: "older", Title: "older chat"}}, Notice: "Waiting for server2"}
			v, wait = v.Update(wait())
			require.Contains(t, v.View().Content, "newer chat")
			require.Contains(t, v.View().Content, "Waiting for server2")
			require.Contains(t, v.View().Content, "Enter open")

			for _, key := range tt.keys {
				v, _ = v.Update(key)
			}
			api.updates <- SessionUpdate{Sessions: []chat.SessionSummary{{ID: "server", Title: "server chat"}, {ID: "newer", Title: "newer chat"}, {ID: "older", Title: "older chat"}}}
			v, _ = v.Update(wait())
			require.Contains(t, ansi.Strip(v.View().Content), tt.wantFirst)
			require.NotContains(t, v.View().Content, "Waiting for")

			v, open := v.Update(enter)
			require.Nil(t, v.(model).picker)
			require.ErrorIs(t, api.lookup.Err(), context.Canceled)
			open()
			require.Equal(t, tt.wantChosen, opened)
		})
	}
}

func TestClosingTheListStopsItsLookup(t *testing.T) {
	tests := []struct {
		name string
		msg  tea.Msg
	}{
		{name: "esc", msg: tea.KeyPressMsg{Code: tea.KeyEsc}},
		{name: "f3", msg: tea.KeyPressMsg{Code: tea.KeyF3}},
		{name: "f4", msg: tea.KeyPressMsg{Code: tea.KeyF4}},
		{name: "ctrl+c", msg: tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}},
		{name: "a panel opens", msg: btwMsg{question: "why"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &liveCatalog{updates: make(chan SessionUpdate, 1)}
			opts := chatOnly(t)
			opts.API = api
			base, _ := newTestModel(t, opts)
			m, wait := runResume(base.(model), "")
			api.updates <- SessionUpdate{}
			wait()

			v, _ := m.Update(tt.msg)

			require.Nil(t, v.(model).picker)
			require.ErrorIs(t, api.lookup.Err(), context.Canceled)
		})
	}
}

func TestResumeWaitsForTheChatThatOpens(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*model)
		want  string
	}{
		{name: "a new chat starts", setup: func(m *model) { m.startingChat = true }, want: reopeningHint},
		{name: "a chat opens", setup: func(m *model) { m.reopening = true }, want: reopeningHint},
		{name: "a message is on its way", setup: func(m *model) { m.hookPending = true }, want: "Wait for this reply to finish, or press esc to stop it."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := chatOnly(t)
			opts.API = &pagedChatAPI{}
			base, _ := newTestModel(t, opts)
			blocked := base.(model)
			tt.setup(&blocked)

			v, load := blocked.Update(tea.KeyPressMsg{Code: tea.KeyF4})
			require.Nil(t, v.(model).picker)
			require.Nil(t, load)
			require.Equal(t, tt.want, v.(model).hint)

			m, load := runResume(base.(model), "")
			v, _ = m.Update(load())
			m = v.(model)
			tt.setup(&m)
			v, open := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
			require.Nil(t, open)
			require.Contains(t, v.View().Content, "Wait until the current chat is ready.")
			v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyDown})
			require.Contains(t, v.View().Content, "Enter open")
		})
	}
}

func TestResumeSaysWhyTheListIsEmpty(t *testing.T) {
	tests := []struct {
		name   string
		update SessionUpdate
		want   string
	}{
		{name: "no chats", want: "No earlier chats."},
		{name: "no source answers", update: SessionUpdate{Err: errors.New("build server: timed out")}, want: "Build server: timed out"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &liveCatalog{updates: make(chan SessionUpdate, 1)}
			opts := chatOnly(t)
			opts.API = api
			base, _ := newTestModel(t, opts)
			m, wait := runResume(base.(model), "")
			api.updates <- tt.update
			close(api.updates)

			v, wait := m.Update(wait())
			v, _ = v.Update(wait())

			require.Contains(t, v.View().Content, tt.want)
			require.Contains(t, v.View().Content, "Esc close")
			require.NotContains(t, v.View().Content, "Loading")
		})
	}
}

func TestListPointer(t *testing.T) {
	opts := chatOnly(t)
	opts.API = &pagedChatAPI{}
	opts.Models = []chat.ModelOption{{ID: "swift", Name: "Swift"}, {ID: "deep", Name: "Deep"}}
	base, _ := newTestModel(t, opts)
	for _, size := range []tea.WindowSizeMsg{{Width: 42, Height: 10}, {Width: 180, Height: 35}} {
		v, _ := base.Update(size)
		m, load := runResume(v.(model), "")
		v, _ = m.Update(load())
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnd})
		row := func(text string) int {
			for i, s := range strings.Split(ansi.Strip(v.View().Content), "\n") {
				if strings.Contains(s, text) {
					return i
				}
			}
			t.Fatalf("missing %q in %s", text, v.View().Content)
			return -1
		}
		require.Equal(t, tea.MouseModeCellMotion, v.View().MouseMode)
		y := row("saved 18")
		v, _ = v.Update(tea.MouseClickMsg{X: size.Width - 1, Y: y, Button: tea.MouseLeft})
		require.Equal(t, 19, v.(model).picker.selected)
		v, cmd := v.Update(tea.MouseClickMsg{X: 5, Y: y, Button: tea.MouseLeft})
		require.Nil(t, cmd)
		require.Equal(t, 18, v.(model).picker.selected)
		require.Equal(t, y, row("❯ saved 18"))
		v, _ = v.Update(tea.MouseWheelMsg{X: 5, Y: y, Button: tea.MouseWheelDown})
		require.Equal(t, 19, v.(model).picker.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
		v, _ = runModel(v.(model), "")
		v, _ = v.Update(tea.MouseClickMsg{X: 5, Y: row("Deep"), Button: tea.MouseLeft})
		require.Equal(t, 2, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyHome})
		require.Zero(t, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
		require.Equal(t, 2, v.(model).info.selected)
		require.Empty(t, v.(model).opts.ModelID)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyF2})
		require.NotEqual(t, tea.MouseModeCellMotion, v.View().MouseMode)
		v, _ = v.Update(tea.MouseClickMsg{X: 5, Y: row("Swift"), Button: tea.MouseLeft})
		require.Equal(t, 2, v.(model).info.selected)
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyF2})
		v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
		require.Equal(t, "deep", v.(model).opts.ModelID)
		m = v.(model).openInfo(newConfirm("Confirm", nil, "yes", "no", nil))
		require.False(t, m.canPointList())
		m = m.openInfo(&infoPanel{kind: infoList, items: []string{"First", "Second"}})
		require.False(t, m.canPointList())
	}
}

func TestPickerIDsSurviveResize(t *testing.T) {
	opts := chatOnly(t)
	title := "Engineering review with additional context"
	opts.Models = []chat.ModelOption{{ID: "review-01", Name: title}, {ID: "review-02", Name: title}}
	v, _ := newTestModel(t, opts)
	v, _ = runModel(v.(model), "")
	v, _ = v.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	require.Contains(t, v.View().Content, "review-01")
	require.Contains(t, v.View().Content, "review-02")
	v, _ = v.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m, _ := runResume(v.(model), "")
	v, _ = m.Update(sessionsMsg{picker: m.picker, done: true, SessionUpdate: SessionUpdate{Sessions: []chat.SessionSummary{{ID: strings.Repeat("x", 36) + "-42", Title: title}}}})
	require.Contains(t, v.View().Content, "-42")
}
