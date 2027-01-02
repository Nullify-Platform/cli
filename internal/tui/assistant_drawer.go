package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/nullify-platform/cli/internal/chat"
)

type assistantDrawer struct {
	open   bool
	input  *textarea.Model
	lines  []string
	offset int
}

type assistantConfirmMsg struct {
	id         int
	tool, args string
	reply      chan bool
}

func (c modelUIController) ConfirmAction(ctx context.Context, tool, args string) error {
	if c.post == nil {
		return errors.New("assistant controls are unavailable")
	}
	reply := make(chan bool, 1)
	c.post(assistantConfirmMsg{id: c.id, tool: tool, args: args, reply: reply})
	select {
	case allowed := <-reply:
		if !allowed {
			return errors.New("the user declined the action, do not retry it")
		}
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func meetingInvocation(text string) bool {
	words := strings.Fields(text)
	return len(words) > 0 && strings.EqualFold(words[0], "/meeting")
}

func runMeeting(m model, _ string) (model, tea.Cmd) {
	const instructions = "Run nullify meeting join in a separate terminal. Paste the private link at the prompt, then confirm everyone agrees. Press Ctrl+C to leave."
	if m.assistantVisible() {
		m.recordAssistantLine("Meetings", instructions)
		return m, nil
	}
	return m, m.println(instructions)
}

func (m model) assistantAllowed() bool {
	return m.opts.Assistant != nil && m.opts.Connect == nil && m.trust == nil && !m.approvalOpen() && !m.reopening && !m.startingChat &&
		!m.fleetOverlayModalActive() && (m.info == nil || m.info.kind != infoConfirm)
}

func (m model) assistantVisible() bool {
	return m.drawer.open && m.assistantAllowed()
}

func (m model) openAssistant() (model, tea.Cmd) {
	if m.drawer.input == nil {
		input := newChatInput(m.theme, "Ask about your agents…")
		m.drawer.input = &input
	}
	m.drawer.open = true
	m.pointer = pointerState{}
	m.hint = ""
	m.resizeAssistant()
	if m.fleetAutoRefreshActive() {
		m.stopFleetTick()
		return m, m.refreshFleet()
	}
	return m, nil
}

func (m *model) resizeAssistant() {
	if in := m.drawer.input; in != nil {
		in.MaxHeight = min(4, max(1, m.height-8))
		in.SetWidth(max(1, m.assistantWidth()-6))
	}
}

func (m *model) closeAssistant() {
	m.drawer.open = false
	m.cancelVoiceConsent()
	if !m.fleetAutoRefreshActive() {
		m.stopFleetTick()
	}
}

func (m *model) recordAssistantLine(speaker, text string) {
	text = strings.TrimSpace(chat.SafeText(text))
	if text == "" {
		return
	}
	if len(text) > chat.MaxMessageBytes {
		text = strings.ToValidUTF8(text[:chat.MaxMessageBytes], "") + "…"
	}
	lines := append(m.drawer.lines, chat.SafeLine(speaker)+"  "+text)
	m.drawer.lines = lines[max(0, len(lines)-40):]
	m.drawer.offset = 0
}

func (m model) editAssistant(msg tea.Msg) (model, tea.Cmd) {
	if m.assistant != nil && m.assistant.confirm != nil {
		return m, nil
	}
	var cmd tea.Cmd
	*m.drawer.input, cmd = m.drawer.input.Update(msg)
	m.hint = ""
	return m, cmd
}

func (m model) assistantFleet() (model, tea.Cmd) {
	m.closeAssistant()
	if m.info != nil && m.info.kind == infoFleet {
		return m, nil
	}
	return m.openFleetOverlay()
}

func (m model) assistantKey(k tea.KeyPressMsg, quiet bool) (model, tea.Cmd) {
	key := k.String()
	if m.assistant != nil && m.assistant.confirm != nil {
		req := m.assistant.confirm
		switch key {
		case "ctrl+y":
			if k.IsRepeat || !quiet || !m.assistantActionFits() {
				return m, nil
			}
			req.reply <- true
		case "esc", "ctrl+c":
			req.reply <- false
		default:
			return m, nil
		}
		m.assistant.confirm = nil
		return m, nil
	}

	switch key {
	case "esc", "f6":
		m.closeAssistant()
		return m, nil
	case "ctrl+c":
		if m.assistant != nil {
			return runAssistant(m, "stop")
		}
		if m.drawer.input.Value() != "" {
			m.drawer.input.Reset()
		} else {
			m.closeAssistant()
		}
		return m, nil
	case "f5", "alt+f":
		if key == "alt+f" && m.drawer.input.Length() > 0 {
			return m.editAssistant(k)
		}
		return m.assistantFleet()
	case "pgup", "pgdown":
		lines, space := m.assistantHistory()
		delta := max(1, space-1)
		if key == "pgdown" {
			delta = -delta
		}
		m.drawer.offset = max(0, min(m.drawer.offset+delta, len(lines)-space))
		return m, nil
	case "enter":
		text := strings.TrimSpace(m.drawer.input.Value())
		if text == "" {
			return m, nil
		}
		if len(text) > chat.MaxMessageBytes {
			m.setHint("Message exceeds 64 KiB")
			return m, nil
		}
		if m.assistant != nil && text != "/assistant stop" && text != "/assistant clear" {
			m.setHint("Busy · Ctrl+C stops Assistant")
			return m, nil
		}
		m.drawer.input.Reset()
		m.hint = ""
		if text == "/agents" {
			return m.assistantFleet()
		}
		if meetingInvocation(text) {
			return runMeeting(m, "")
		}
		if strings.HasPrefix(text, "/assistant ") || strings.HasPrefix(text, "/talk ") {
			name, sub, _ := strings.Cut(text, " ")
			if strings.EqualFold(strings.TrimSpace(sub), "voice") {
				m.setHint("Use /voice for voice or dictate from the main prompt")
				m.drawer.input.SetValue(name + " voice")
				return m, nil
			}
			return runAssistant(m, sub)
		}
		if text == "/voice" || strings.HasPrefix(text, "/voice ") {
			return runVoice(m, strings.TrimSpace(strings.TrimPrefix(text, "/voice")))
		}
		if m.voice.cancel != nil {
			return m.sendVoiceText(text)
		}
		return m.askAssistant(text, false)
	default:
		return m.editAssistant(k)
	}
}

func (m model) assistantWidth() int { return max(8, min(100, m.mainWidth())) }

func (m model) assistantHistory() ([]string, int) {
	inner := m.assistantWidth() - 4
	rows := max(1, m.height-6-m.drawer.input.Height())
	if m.voiceConsentPending() {
		prompt := wrapText("Send microphone audio to Nullify? Replies play aloud. Use headphones.", inner)
		return prompt[:min(rows, len(prompt))], rows
	}
	if len(m.drawer.lines) == 0 {
		return wrapText("Try “Which agents need me?” or “Summarise the running jobs.”", inner), rows
	}
	return wrapText(strings.Join(m.drawer.lines, "\n\n"), inner), rows
}

func (m model) assistantAction() []string {
	req := m.assistant.confirm
	width := m.assistantWidth() - 4
	var formatted bytes.Buffer
	if json.Indent(&formatted, bytes.TrimSpace([]byte(req.args)), "", "  ") != nil {
		return commandRows(strconv.QuoteToASCII(req.tool)+" "+strconv.QuoteToASCII(req.args), width)
	}
	details := formatted.String()
	if strings.HasPrefix(details, "{\n") {
		details = strings.TrimSuffix(strings.TrimPrefix(details, "{\n"), "\n}")
	}
	var preview strings.Builder
	preview.WriteString(chat.SafeLine(req.tool))
	preview.WriteByte('\n')
	for _, r := range details {
		if r == '\n' || r >= ' ' && r <= '~' {
			preview.WriteRune(r)
		} else {
			quoted := strconv.QuoteRuneToASCII(r)
			preview.WriteString(quoted[1 : len(quoted)-1])
		}
	}
	return commandRows(preview.String(), width)
}

func (m model) assistantActionFits() bool {
	return m.mainWidth() >= 40 && len(m.assistantAction())+5 <= m.height
}

func (m model) assistantView() string {
	width := m.assistantWidth()
	inner := width - 4
	if m.assistant != nil && m.assistant.confirm != nil {
		rows := []string{m.theme.Bold.Render("Review Assistant action")}
		if m.assistantActionFits() {
			rows = append(rows, m.assistantAction()...)
			rows = append(rows, m.theme.Accent.Render("Ctrl+Y approve · Esc decline"))
		} else {
			rows = append(rows, "Enlarge to review · Esc decline")
		}
		return box(rows, width, m.theme)
	}
	approvals, running, _ := m.fleetCounts()
	status := fmt.Sprintf(" · %d running · %d waiting", running, approvals)
	if m.fleet.lastErr != "" {
		status = " · Fleet unavailable"
	}
	if m.assistant != nil {
		status = " · " + m.assistant.status
	}
	title := m.theme.Accent.Render("Assistant") + m.theme.Muted.Render(ansi.Truncate(status, max(1, inner-9), "…"))
	rows := []string{title}
	lines, space := m.assistantHistory()
	end := max(min(space, len(lines)), len(lines)-m.drawer.offset)
	rows = append(rows, lines[max(0, end-space):end]...)
	rows = append(rows, m.theme.Muted.Render(strings.Repeat("─", inner)))
	rows = append(rows, prefixLines(strings.Split(m.drawer.input.View(), "\n"), m.theme.Accent.Render("❯ "))...)
	return box(rows, width, m.theme)
}

func (m model) assistantFooter(width int) string {
	agents := "Alt+F agents"
	if m.drawer.input.Length() > 0 {
		agents = "/agents"
	}
	text := agents + " · Alt+V voice · Esc hide"
	if width >= 54 {
		text = "Enter send · " + text
	}
	if width >= 74 {
		text += " · PgUp/PgDn history"
	}
	if m.assistant != nil {
		text = "Ctrl+C stop · Esc hide"
	}
	if m.assistant != nil && m.assistant.confirm != nil {
		if m.voice.cancel != nil {
			return ansi.Truncate("  Mic live · Alt+V stop · Review required", width, "…")
		}
		return ansi.Truncate("  Review required", width, "…")
	}
	if m.hint != "" && m.now().Before(m.hintUntil) {
		text = m.hint
	}
	if voice := m.voiceStatus(); voice != "" {
		text = voice
	}
	return ansi.Truncate("  "+m.theme.Muted.Render(text), width, "…")
}
