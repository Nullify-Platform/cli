package tui

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

type historyPageMsg struct {
	request  int
	chatID   string
	page     int
	messages []chat.HistoryMessage
	more     bool
	err      error
}

func runHistory(m model, args string) (model, tea.Cmd) {
	if m.opts.API == nil {
		m.setHint("Saved history is unavailable on this backend.")
		return m, nil
	}
	page := 1
	if args != "" {
		n, err := strconv.Atoi(args)
		if err != nil || n <= 0 || n > 1+math.MaxInt32/20 {
			m.setHint("Use /history or /history followed by a positive page number.")
			return m, nil
		}
		page = n
	}
	m.historyRequest++
	request, chatID, api, ctx := m.historyRequest, m.chatID, m.opts.API, m.ctx
	m.setHint("Loading saved messages…")
	return m, m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, actionTimeout)
		defer cancel()
		messages, more, err := api.HistoryPage(ctx, chatID, page, 20)
		return historyPageMsg{request: request, chatID: chatID, page: page, messages: messages, more: more, err: err}
	})
}

func (m model) historyPageLoaded(msg historyPageMsg) (tea.Model, tea.Cmd) {
	if msg.request != m.historyRequest || msg.chatID != m.chatID || m.reopening || m.startingChat {
		return m, nil
	}
	m.setHint("")
	if msg.err != nil {
		return m, m.notice(transcript.NoticeError, chat.SafeLine(msg.err.Error()))
	}
	if len(msg.messages) == 0 {
		m.setHint("No saved messages on this page.")
		return m, nil
	}
	title := fmt.Sprintf("Saved messages · page %d", msg.page)
	if msg.more {
		title += fmt.Sprintf(" · /history %d for older messages", msg.page+1)
	}
	var lines []string
	for _, h := range msg.messages {
		who := "You"
		if h.IsNullify {
			who = "Nullify"
		}
		lines = append(lines, who+"  "+chat.SafeLine(h.CreatedAt))
		lines = append(lines, strings.Split(wrapLines(chat.SafeText(h.Body), m.infoWidth()-4), "\n")...)
		lines = append(lines, "")
	}
	return m.showInfo(newPager(title, lines)), nil
}
