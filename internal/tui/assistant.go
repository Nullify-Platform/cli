package tui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/topagent"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	assistantTimeout     = 2 * time.Minute
	maxScreenSummarySize = 4000
)

// AssistantRunner executes stateless top-level client agent prompts inside the TUI.
type AssistantRunner interface {
	Run(ctx context.Context, prompt string, ui topagent.UIController, onStatus func(string)) (string, error)
	Reset()
}

type assistantRun struct {
	dictating bool
	id        int
	status    string
	cancel    context.CancelFunc
	confirm   *assistantConfirmMsg
}

type (
	assistantStatusMsg struct {
		id     int
		status string
	}
	assistantDoneMsg struct {
		id     int
		answer string
		err    error
	}
	uiReadScreenMsg struct {
		reply chan topagent.ScreenSnapshot
	}
	uiNavigateViewMsg struct {
		view  string
		reply chan uiNavigateResult
	}
	uiRunSlashMsg struct {
		command string
		reply   chan uiSlashResult
	}
)

type uiNavigateResult struct {
	snapshot topagent.ScreenSnapshot
	err      error
}

type uiSlashResult struct {
	output string
	err    error
}

// modelUIController bridges background topagent tool calls to the Bubble Tea event loop.
type modelUIController struct {
	post func(tea.Msg)
	id   int
}

func (c modelUIController) ReadScreen(ctx context.Context) (topagent.ScreenSnapshot, error) {
	if c.post == nil {
		return topagent.ScreenSnapshot{}, errors.New("TUI controller is unavailable")
	}
	reply := make(chan topagent.ScreenSnapshot, 1)
	c.post(uiReadScreenMsg{reply: reply})
	select {
	case snap := <-reply:
		return snap, nil
	case <-ctx.Done():
		return topagent.ScreenSnapshot{}, ctx.Err()
	}
}

func (c modelUIController) NavigateView(ctx context.Context, view string) (topagent.ScreenSnapshot, error) {
	if c.post == nil {
		return topagent.ScreenSnapshot{}, errors.New("TUI controller is unavailable")
	}
	reply := make(chan uiNavigateResult, 1)
	c.post(uiNavigateViewMsg{view: view, reply: reply})
	select {
	case res := <-reply:
		return res.snapshot, res.err
	case <-ctx.Done():
		return topagent.ScreenSnapshot{}, ctx.Err()
	}
}

func (c modelUIController) RunSlashCommand(ctx context.Context, command string) (string, error) {
	if c.post == nil {
		return "", errors.New("TUI controller is unavailable")
	}
	reply := make(chan uiSlashResult, 1)
	c.post(uiRunSlashMsg{command: command, reply: reply})
	select {
	case res := <-reply:
		return res.output, res.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func runAssistant(m model, args string) (model, tea.Cmd) {
	runner := m.opts.Assistant
	if runner == nil {
		m.setHint("Top-level assistant is unavailable in this session.")
		return m, nil
	}

	prompt := strings.TrimSpace(args)
	if prompt == "" {
		return m.openAssistant()
	}
	if meetingInvocation(prompt) {
		return runMeeting(m, "")
	}
	if m.voice.cancel != nil {
		switch strings.ToLower(prompt) {
		case "stop", "cancel":
			return runVoice(m, "stop")
		case "clear", "reset":
			m.stopVoice()
			runner.Reset()
			m.drawer = assistantDrawer{}
			return m, m.println("Microphone off. Assistant conversation cleared.")
		case "voice":
			m.setHint("Stop live voice with Alt+V before dictating.")
			return m, nil
		}
		return m.sendVoiceText(prompt)
	}

	switch strings.ToLower(prompt) {
	case "clear", "reset":
		if m.assistant != nil {
			m.assistant.cancel()
			m.assistant = nil
		}
		runner.Reset()
		m.drawer = assistantDrawer{}
		return m, m.println(m.theme.Muted.Render("Assistant conversation cleared."))
	case "stop", "cancel":
		if m.assistant == nil {
			m.setHint("No assistant turn is running.")
			return m, nil
		}
		m.assistant.cancel()
		m.assistant = nil
		return m, m.println(m.theme.Muted.Render("Assistant stopped."))
	}

	if m.assistant != nil {
		m.setHint("Assistant is already running. Use /assistant stop to cancel it.")
		return m, nil
	}

	return m.askAssistant(prompt, strings.EqualFold(prompt, "voice"))
}

func (m model) askAssistant(prompt string, dictate bool) (model, tea.Cmd) {
	runner := m.opts.Assistant
	var listener *topagent.CommandListener
	if dictate {
		listener = topagent.NewCommandListener("")
		if listener == nil {
			m.setDraft("/assistant ", "")
			m.setHint("Type your question. Set NULLIFY_STT_CMD to enable dictation.")
			return m, nil
		}
	}

	m.assistantID++
	id := m.assistantID
	runCtx, cancel := context.WithTimeout(m.baseCtx(), assistantTimeout)
	m.assistant = &assistantRun{
		id:     id,
		status: "thinking…",
		cancel: cancel,
	}

	rt := m.rt
	if listener != nil {
		m.assistant.dictating = true
		m.assistant.status = "Listening… Esc to cancel"
		return m, rt.track(func() tea.Msg {
			defer cancel()
			text, err := listener.Listen(runCtx)
			return assistantDoneMsg{id: id, answer: text, err: err}
		})
	}

	m.recordAssistantLine("You", prompt)
	ctrl := modelUIController{post: rt.post, id: id}
	return m, rt.track(func() tea.Msg {
		defer cancel()
		answer, err := runner.Run(runCtx, prompt, ctrl, func(status string) {
			rt.post(assistantStatusMsg{id: id, status: chat.SafeLine(status)})
		})
		return assistantDoneMsg{id: id, answer: answer, err: err}
	})
}

func (m model) assistantStatusUpdated(msg assistantStatusMsg) model {
	if m.assistant != nil && m.assistant.id == msg.id {
		m.assistant.status = msg.status
	}
	return m
}

func (m model) assistantFinished(msg assistantDoneMsg) (tea.Model, tea.Cmd) {
	if m.assistant == nil || m.assistant.id != msg.id {
		return m, nil
	}
	dictating := m.assistant.dictating
	m.assistant = nil
	if dictating {
		text := chat.SafeLine(msg.answer)
		switch {
		case msg.err != nil:
			m.setHint("Dictation failed. Check NULLIFY_STT_CMD or type your question.")
		case text == "":
			m.setHint("No speech detected. Try /assistant voice again.")
		case len("/assistant ")+len(text) > chat.MaxMessageBytes:
			m.setHint("Dictation exceeds 64 KiB. Try a shorter question.")
		case m.input.Value() != "":
			m.setHint("Kept your typed draft and discarded the dictation.")
		default:
			m.setDraft("/assistant "+text, "")
			m.setHint("Review your question and press Enter to send.")
		}
		return m, nil
	}
	if msg.err != nil {
		if errors.Is(msg.err, context.Canceled) {
			return m, m.println(m.theme.Muted.Render("Assistant cancelled."))
		}
		m.recordAssistantLine("Error", msg.err.Error())
		return m, m.notice(transcript.NoticeError, "/assistant: "+chat.Sentence(chat.SafeLine(msg.err.Error())))
	}
	answer := strings.TrimSpace(msg.answer)
	if answer == "" {
		return m, nil
	}
	m.recordAssistantLine("Assistant", answer)
	if m.assistantVisible() {
		return m, nil
	}
	return m, m.println(m.render.Render(transcript.AnswerItem{Markdown: answer}, m.mainWidth()))
}

// screenSnapshot builds a plain-text snapshot of the current TUI screen for topagent.UIController.
func (m model) screenSnapshot() topagent.ScreenSnapshot {
	m.drawer = assistantDrawer{}
	m.cache = &renderCache{}
	if m.approvalOpen() || m.trust != nil || m.fleetOverlayModalActive() || m.search != nil || m.overlay == overlayPicker || m.info != nil && m.info.kind == infoConfirm {
		return topagent.ScreenSnapshot{View: m.activeViewName(), Title: "Input hidden"}
	}
	m.input = newChatInput(m.theme, "")
	m.resizeInput()
	m.completions = nil
	m.hint = ""
	view := m.activeViewName()
	title := m.activeViewTitle(view)

	var statusParts []string
	if footer := strings.TrimSpace(ansi.Strip(m.footerView())); footer != "" {
		statusParts = append(statusParts, footer)
	}
	if status := strings.TrimSpace(ansi.Strip(m.statusView())); status != "" {
		statusParts = append(statusParts, status)
	}

	rendered := strings.TrimSpace(ansi.Strip(m.screen()))
	var lines []string
	for _, line := range strings.Split(rendered, "\n") {
		if t := strings.TrimRight(line, " \t"); t != "" {
			lines = append(lines, t)
		}
	}
	summary := strings.Join(lines, "\n")
	if len(summary) > maxScreenSummarySize {
		summary = summary[:maxScreenSummarySize-15] + "\n...[truncated]"
	}

	return topagent.ScreenSnapshot{
		View:       view,
		Title:      title,
		StatusBar:  strings.Join(statusParts, " | "),
		Summary:    summary,
		Width:      m.width,
		Height:     m.height,
		ActiveChat: m.chatID,
	}
}

func (m model) activeViewName() string {
	switch {
	case m.info != nil && m.info.kind == infoFleet:
		return "fleet"
	case m.overlay == overlayPicker:
		return "sessions"
	case m.overlay == overlayHelp:
		return "help"
	case m.info != nil && m.info.kind == infoWork && m.info.work != nil && m.info.work.page != nil:
		lower := strings.ToLower(m.info.work.page.Title)
		switch {
		case strings.Contains(lower, "inbox") || strings.Contains(lower, "action"):
			return "inbox"
		case strings.Contains(lower, "review"):
			return "reviews"
		case strings.Contains(lower, "ticket"):
			return "tickets"
		default:
			return "inbox"
		}
	case m.info != nil && strings.Contains(strings.ToLower(m.info.title), "agent"):
		return "agents"
	case m.home.open || m.showWelcome():
		return "home"
	default:
		return "chat"
	}
}

func (m model) activeViewTitle(view string) string {
	if m.info != nil {
		if m.info.work != nil && m.info.work.page != nil && m.info.work.page.Title != "" {
			return chat.SafeLine(m.info.work.page.Title)
		}
		if m.info.title != "" {
			return chat.SafeLine(m.info.title)
		}
	}
	if m.state.Title != "" {
		return chat.SafeLine(m.state.Title)
	}
	switch view {
	case "home":
		return "Home"
	case "sessions":
		return "Sessions"
	case "fleet":
		return "Agent Fleet"
	case "agents":
		return "Background Agents"
	default:
		return "Nullify Chat"
	}
}

func (m model) navigateView(view string) (model, tea.Cmd, error) {
	target := strings.ToLower(strings.TrimSpace(view))
	if !slices.Contains(topagent.ValidNavigationViews, target) {
		return m, nil, fmt.Errorf("unknown view %q: choose one of %s", view, strings.Join(topagent.ValidNavigationViews, ", "))
	}

	if m.trust != nil || m.approvalOpen() || m.fleetOverlayModalActive() || m.info != nil && m.info.kind == infoConfirm {
		return m, nil, errors.New("complete the active question before navigating")
	}
	switch target {
	case "home":
		m = m.closePicker()
		m = m.closeInfo()
		m.overlay = overlayNone
		m.home.open = true
		cmd := m.refreshHome()
		return m, cmd, nil
	case "chat":
		m = m.closePicker()
		m = m.closeInfo()
		m.overlay = overlayNone
		m.home.open = false
		return m, nil, nil
	case "sessions":
		m = m.closeInfo()
		m.overlay = overlayNone
		m.home.open = false
		next, cmd := runResume(m, "")
		return next, cmd, nil
	case "fleet":
		m = m.closePicker()
		m.overlay = overlayNone
		m.home.open = false
		m = m.openFleetOverlayPanel()
		m.stopFleetTick()
		return m, m.refreshFleet(), nil
	case "agents":
		m = m.closePicker()
		m.overlay = overlayNone
		m.home.open = false
		next, cmd := runAgents(m, "")
		return next, cmd, nil
	case "inbox", "reviews", "tickets":
		m = m.closePicker()
		m.overlay = overlayNone
		m.home.open = false
		c, ok := m.findCommand(target)
		if !ok {
			return m, nil, fmt.Errorf("view %q is not available in this session", target)
		}
		next, cmd := c.run(m, "")
		return next, cmd, nil
	default:
		return m, nil, fmt.Errorf("unknown view %q", view)
	}
}

func (m model) runAgentSlashCommand(command string) (model, tea.Cmd, string, error) {
	if m.trust != nil || m.approvalOpen() || m.fleetOverlayModalActive() || m.info != nil && m.info.kind == infoConfirm {
		return m, nil, "", errors.New("complete the active question before navigating")
	}
	normalized, err := topagent.ValidateSlashCommand(command)
	if err != nil {
		return m, nil, "", err
	}
	name, args, _ := strings.Cut(strings.TrimPrefix(normalized, "/"), " ")
	c, ok := m.findCommand(strings.ToLower(strings.TrimSpace(name)))
	if !ok {
		return m, nil, "", fmt.Errorf("slash command /%s is not available in this session", name)
	}
	next, cmd := c.run(m, strings.TrimSpace(args))
	summary := fmt.Sprintf("Executed %s (active view: %s)", normalized, next.activeViewName())
	if next.hint != "" {
		summary += " — " + chat.SafeLine(next.hint)
	}
	return next, cmd, summary, nil
}
