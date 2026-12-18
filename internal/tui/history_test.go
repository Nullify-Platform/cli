package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

type pagedChatAPI struct{ stubAPI }

func (a *pagedChatAPI) ListSessions(_ context.Context, limit int, token string) ([]chat.SessionSummary, string, error) {
	a.record(fmt.Sprintf("list %d %s", limit, token))
	if token == "older" {
		return []chat.SessionSummary{{ID: "old", Title: "second page"}}, "", nil
	}
	rows := make([]chat.SessionSummary, 20)
	for i := range rows {
		rows[i] = chat.SessionSummary{ID: fmt.Sprint(i), Title: fmt.Sprintf("saved %d", i)}
	}
	return rows, "older", nil
}

func TestResumePagesAndStaleLoads(t *testing.T) {
	opts := chatOnly(t)
	api := &pagedChatAPI{}
	opts.API = api
	v, _ := newTestModel(t, opts)
	m, cmd := runResume(v.(model), "")
	v, _ = m.Update(cmd())
	m = v.(model)
	m.height = 12
	m.picker.selected = 19
	require.Contains(t, m.View().Content, "saved 19")
	v, cmd = m.pickerKey("right")
	v, _ = v.Update(cmd())
	require.Contains(t, v.View().Content, "second page")
	v, cmd = v.(model).pickerKey("left")
	v, _ = v.Update(cmd())
	require.Contains(t, v.View().Content, "saved 0")
	v, cmd = v.(model).pickerKey("right")
	v, _ = v.(model).pickerKey("esc")
	v, _ = v.Update(cmd())
	require.Nil(t, v.(model).picker)
	require.Equal(t, []string{"list 20 ", "list 20 older", "list 20 ", "list 20 older"}, api.calls)
}

func TestSavedHistoryIsScopedToChat(t *testing.T) {
	opts := chatOnly(t)
	opts.History = []chat.HistoryMessage{{Body: "private reply", IsNullify: true}}
	api := &stubAPI{history: []chat.HistoryMessage{{Body: "older message"}}}
	opts.API = api
	v, _ := newTestModel(t, opts)
	m := v.(model)
	require.Contains(t, m.markdown(), "private reply")
	m, cmd := runHistory(m, "2")
	page := cmd()
	v, _ = m.Update(page)
	require.Equal(t, []string{"HistoryPage c1 2 20"}, api.calls)
	require.Contains(t, v.View().Content, "older message")
	require.Contains(t, v.View().Content, "/history 3")
	v, _ = m.Update(reopenedMsg{session: quietSession("second"), history: []chat.HistoryMessage{{Body: "new reply", IsNullify: true}}})
	v, _ = v.Update(page)
	v, _ = v.Update(approvalsMsg{chatID: "c1", actions: []chat.ChatAction{{ActionID: "stale"}}})
	m = v.(model)
	require.Nil(t, m.info)
	require.Nil(t, m.serverPanel)
	require.True(t, m.memorySent)
	require.NotContains(t, m.markdown(), "private reply")
	require.Contains(t, m.markdown(), "new reply")
	v, _ = m.Update(reopenedMsg{session: quietSession("third"), clear: true})
	require.Empty(t, v.(model).exported)
	require.False(t, v.(model).memorySent)
}

func TestPromptRecallExcludesCredentials(t *testing.T) {
	v, _ := newTestModel(t, chatOnly(t))
	m := v.(model)
	for _, prompt := range []string{"/search https://example.org/?X-Amz-Signature=abc", "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa", strings.Repeat("x", 20000)} {
		require.Nil(t, m.addHistory(prompt))
	}
	require.Empty(t, m.history)
}

func TestScrollbackBounds(t *testing.T) {
	var b transcriptBuffer
	for i := range 10010 {
		b.append(outputMsg{text: fmt.Sprint(i)}, nil, 90)
	}
	require.Len(t, b.entries, 10000)
	require.Equal(t, "10", b.entries[0].text)
	b.resize(nil, 80)
	require.Equal(t, "10009", b.lines[len(b.lines)-1])
	b.append(outputMsg{text: strings.Repeat("x", maxScrollBytes+1)}, nil, 80)
	require.Contains(t, b.entries[len(b.entries)-1].text, "scrollback limit")
}

func BenchmarkFullScrollbackAppend(b *testing.B) {
	var buf transcriptBuffer
	for range 10000 {
		buf.append(outputMsg{text: "previous row"}, nil, 90)
	}
	b.ReportAllocs()
	for b.Loop() {
		buf.append(outputMsg{text: "incoming row"}, nil, 90)
	}
}

func TestExportRetainsRecentContentWithinLimit(t *testing.T) {
	v, _ := newTestModel(t, chatOnly(t))
	m := v.(model)
	m.keep(transcript.AnswerItem{Markdown: strings.Repeat("x", maxExportBytes)})
	m.keep(transcript.UserItem{Text: "latest"})
	require.Len(t, m.exported, 1)
	require.Equal(t, 6, m.exportBytes)
	require.Contains(t, m.markdown(), "export limits")
	require.Contains(t, m.markdown(), "latest")
	m.resetExport()
	require.Zero(t, m.exportBytes)
	require.NotContains(t, m.markdown(), "export limits")
}

type snapshotAPI struct{ stubAPI }

func (a *snapshotAPI) SessionCatalog(context.Context) <-chan SessionUpdate {
	a.record("catalog")
	var sessions []chat.SessionSummary
	for i := 1; i <= 31; i++ {
		sessions = append(sessions, chat.SessionSummary{ID: fmt.Sprint(i), Title: fmt.Sprintf("saved %d", i)})
	}
	updates := make(chan SessionUpdate, 1)
	updates <- SessionUpdate{Sessions: sessions, Notice: "Unavailable: host\nname"}
	close(updates)
	return updates
}

func TestResumeSearchesEntireCatalog(t *testing.T) {
	opts := chatOnly(t)
	api := &snapshotAPI{}
	opts.API = api
	v, _ := newTestModel(t, opts)
	m, cmd := runResume(v.(model), "saved 31")
	require.Contains(t, m.View().Content, "Loading saved chats")
	v, _ = m.Update(cmd())
	m = v.(model)
	m.width, m.height = 42, 10
	require.Len(t, m.picker.sessions, 1)
	require.Contains(t, m.View().Content, "saved 31")
	require.Contains(t, m.View().Content, "Unavailable: host")
	require.NotContains(t, m.View().Content, "page 1")
	v, _ = m.pickerKey("ctrl+u")
	m = v.(model)
	require.Len(t, m.picker.sessions, 31)
	require.Contains(t, m.View().Content, "Unavailable: host")
	require.Equal(t, []string{"catalog"}, api.calls)
}
