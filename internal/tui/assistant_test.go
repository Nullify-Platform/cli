package tui

import (
	"context"
	"strings"
	"sync"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/topagent"
)

type stubAssistantRunner struct {
	mu         sync.Mutex
	prompts    []string
	resetCount int
	runFn      func(ctx context.Context, prompt string, ui topagent.UIController, onStatus func(string)) (string, error)
}

func (s *stubAssistantRunner) Run(ctx context.Context, prompt string, ui topagent.UIController, onStatus func(string)) (string, error) {
	s.mu.Lock()
	s.prompts = append(s.prompts, prompt)
	fn := s.runFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, prompt, ui, onStatus)
	}
	if onStatus != nil {
		onStatus("calling read_screen…")
	}
	return "Assistant reply for: " + prompt, nil
}

func (s *stubAssistantRunner) Reset() {
	s.mu.Lock()
	s.resetCount++
	s.mu.Unlock()
}

func TestScreenSnapshotAndNavigateView(t *testing.T) {
	opts := chatOnly(t)
	opts.Fleet = FleetCallbacks{}
	opts.Commands = []ExternalCommand{
		{
			Name:        "inbox",
			Description: "Show inbox",
			Run: func(context.Context, string) (CommandResult, error) {
				return CommandResult{Work: &output.WorkPage{Title: "Action Inbox", Items: []output.WorkItem{{ID: "1", Title: "Approve deploy"}}}}, nil
			},
		},
		{
			Name:        "reviews",
			Description: "Show PR reviews",
			Run: func(context.Context, string) (CommandResult, error) {
				return CommandResult{Work: &output.WorkPage{Title: "PR Reviews"}}, nil
			},
		},
		{
			Name:        "tickets",
			Description: "Show tickets",
			Run: func(context.Context, string) (CommandResult, error) {
				return CommandResult{Work: &output.WorkPage{Title: "My Tickets"}}, nil
			},
		},
	}

	m := newModel(context.Background(), opts, &backgroundWork{})
	m.width, m.height = 100, 30
	m.state.Title = "Auth Hardening"

	// Initial screen before any scrollback shows welcome/home.
	snap := m.screenSnapshot()
	require.Equal(t, "home", snap.View)
	require.Equal(t, "Auth Hardening", snap.Title)
	require.NotEmpty(t, snap.StatusBar)
	require.NotEmpty(t, snap.Summary)
	require.NotContains(t, snap.Summary, "\x1b")

	// Navigate to fleet overlay.
	next, _, err := m.navigateView("fleet")
	require.NoError(t, err)
	snap = next.screenSnapshot()
	require.Equal(t, "fleet", snap.View)

	// Navigate to sessions picker.
	next, _, err = next.navigateView("sessions")
	require.NoError(t, err)
	snap = next.screenSnapshot()
	require.Equal(t, "sessions", snap.View)

	// Navigate to agents panel (which opens the unified fleet/agents overlay).
	next, _, err = next.navigateView("agents")
	require.NoError(t, err)
	snap = next.screenSnapshot()
	require.Equal(t, "fleet", snap.View)

	// An agent list/detail panel reports view "agents".
	agentDetail := next.openInfo(newPager("Background agent #1", []string{"done"}))
	require.Equal(t, "agents", agentDetail.screenSnapshot().View)

	// Navigate to chat (clears overlays/panels).
	next, _, err = next.navigateView("chat")
	require.NoError(t, err)
	require.Nil(t, next.info)
	require.Equal(t, overlayNone, next.overlay)
	require.False(t, next.home.open)

	// Navigate to inbox, reviews, tickets invokes the respective external command.
	for _, view := range []string{"inbox", "reviews", "tickets"} {
		vModel, cmd, err := next.navigateView(view)
		require.NoError(t, err)
		require.NotNil(t, cmd)
		_ = vModel
	}

	// Unknown view is rejected.
	_, _, err = next.navigateView("unknown")
	require.Error(t, err)
}

func TestRunAgentSlashCommandAllowlist(t *testing.T) {
	m := newModel(context.Background(), chatOnly(t), &backgroundWork{})
	m.width, m.height = 100, 30

	next, cmd, out, err := m.runAgentSlashCommand("/status")
	require.NoError(t, err)
	require.NotNil(t, cmd)
	require.Contains(t, out, "Executed /status")
	_ = next

	for _, blocked := range []string{"/exit", "/quit", "/clear", "/rewind", "/assistant loop"} {
		_, _, _, err := m.runAgentSlashCommand(blocked)
		require.Error(t, err, "expected %q to be blocked", blocked)
	}
}

func TestAssistantSlashCommandLiveStatusAndUIController(t *testing.T) {
	runner := &stubAssistantRunner{}
	opts := chatOnly(t)
	opts.Assistant = runner

	shared := &backgroundWork{}
	var m tea.Model = newModel(context.Background(), opts, shared)
	m, _ = update(m, tea.WindowSizeMsg{Width: 100, Height: 30})

	// /talk alias invokes the same assistant command as /assistant.
	nm := m.(model)
	nm, cmd := nm.runSlash("/talk switch to fleet")
	require.NotNil(t, cmd)
	require.NotNil(t, nm.assistant)
	require.Equal(t, "thinking…", nm.assistant.status)

	// Live status updates render cleanly in liveView.
	nm = nm.assistantStatusUpdated(assistantStatusMsg{id: nm.assistant.id, status: "calling navigate_view…"})
	live := nm.liveView(true)
	require.Contains(t, live, "assistant:")
	require.Contains(t, live, "calling navigate_view")

	// UIController messages round-trip cleanly through model.Update.
	readReply := make(chan topagent.ScreenSnapshot, 1)
	nextM, _ := nm.Update(uiReadScreenMsg{reply: readReply})
	snap := <-readReply
	require.NotEmpty(t, snap.View)

	navReply := make(chan uiNavigateResult, 1)
	nextM, _ = nextM.(model).Update(uiNavigateViewMsg{view: "fleet", reply: navReply})
	navRes := <-navReply
	require.NoError(t, navRes.err)
	require.Equal(t, "fleet", navRes.snapshot.View)

	slashReply := make(chan uiSlashResult, 1)
	nextM, _ = nextM.(model).Update(uiRunSlashMsg{command: "/version", reply: slashReply})
	slashRes := <-slashReply
	require.NoError(t, slashRes.err)
	require.Contains(t, slashRes.output, "/version")

	// Completion prints the answer and clears live assistant status.
	doneM, doneCmd := nextM.(model).Update(assistantDoneMsg{id: nm.assistant.id, answer: "Switched to the Fleet panel."})
	require.Nil(t, doneM.(model).assistant)
	require.NotNil(t, doneCmd)
	msg := doneCmd()
	outMsg, ok := msg.(outputMsg)
	require.True(t, ok)
	require.Contains(t, strings.TrimSpace(outMsg.text), "Switched to the Fleet panel.")

	// /assistant clear resets conversation memory.
	_, clearCmd := doneM.(model).runSlash("/assistant clear")
	require.NotNil(t, clearCmd)
	require.Equal(t, 1, runner.resetCount)
}

func TestAssistantClearCancelsActiveTurnAndIgnoresStaleDone(t *testing.T) {
	runner := &stubAssistantRunner{}
	opts := chatOnly(t)
	opts.Assistant = runner

	var m tea.Model = newModel(context.Background(), opts, &backgroundWork{})
	m, _ = update(m, tea.WindowSizeMsg{Width: 100, Height: 30})
	nm := m.(model)

	// Start an active turn.
	nm, cmd := nm.runSlash("/assistant check posture")
	require.NotNil(t, cmd)
	require.NotNil(t, nm.assistant)
	firstID := nm.assistant.id

	// /assistant clear while active cancels and clears m.assistant without deadlocking.
	clearedM, clearCmd := nm.runSlash("/assistant clear")
	require.NotNil(t, clearCmd)
	require.Nil(t, clearedM.assistant)
	require.Equal(t, 1, runner.resetCount)

	// Stale assistantDoneMsg from the cancelled run must be ignored completely.
	afterStale, staleCmd := clearedM.Update(assistantDoneMsg{id: firstID, answer: "stale reply"})
	require.Nil(t, staleCmd)
	require.Nil(t, afterStale.(model).assistant)

	// Starting a second turn and receiving a stale msg for firstID must not clobber the active second turn.
	secondM, secondCmd := afterStale.(model).runSlash("/assistant list sessions")
	require.NotNil(t, secondCmd)
	require.NotNil(t, secondM.assistant)
	secondID := secondM.assistant.id
	require.NotEqual(t, firstID, secondID)

	afterMismatch, mismatchCmd := secondM.Update(assistantDoneMsg{id: firstID, err: context.Canceled})
	require.Nil(t, mismatchCmd)
	require.NotNil(t, afterMismatch.(model).assistant)
	require.Equal(t, secondID, afterMismatch.(model).assistant.id)
}

func TestAssistantPromptEntry(t *testing.T) {
	for _, entry := range []string{"/assistant", "/talk", "F6"} {
		t.Run(entry, func(t *testing.T) {
			runner := &stubAssistantRunner{}
			opts := chatOnly(t)
			opts.Assistant = runner
			m := newModel(t.Context(), opts, &backgroundWork{})
			m.width, m.height = 80, 24
			require.Contains(t, m.footerView(), assistantKeys()+" Assistant")
			require.Contains(t, m.footerView(), "local tools off")
			var next tea.Model
			if entry == "F6" {
				next, _ = m.handleKey(tea.KeyPressMsg{Code: tea.KeyF6})
			} else {
				m.input.SetValue(entry)
				next, _ = m.enter()
			}
			m = next.(model)
			require.True(t, m.assistantVisible())
			require.Empty(t, m.input.Value())
			require.Nil(t, m.assistant)
			require.Empty(t, runner.prompts)
			m.drawer.input.SetValue("Which jobs need attention?")
			next, _ = m.handleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
			m = next.(model)
			require.NotNil(t, m.assistant)
			defer m.assistant.cancel()
			require.Equal(t, "thinking…", m.assistant.status)
			require.Contains(t, m.screen(), "Which jobs need attention?")
			next, _ = m.assistantFinished(assistantDoneMsg{id: m.assistant.id, answer: "Build needs you."})
			m = next.(model)
			require.Contains(t, m.screen(), "Build needs you.")
			require.True(t, m.assistantVisible())
		})
	}
}

func TestAssistantFromPanelKeepsBothDraftsPrivate(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &stubAssistantRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.input.SetValue("ordinary draft")
	m = m.openInfo(newPager("Review my changes", []string{"Change one", "Change two"}))
	original := m.info
	next, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyF6})
	next, _ = next.Update(tea.PasteMsg{Content: "private question"})
	next, _ = next.Update(tea.WindowSizeMsg{Width: 42, Height: 10})
	m = next.(model)
	require.Contains(t, m.screen(), "private question")
	require.NotContains(t, m.screenSnapshot().Summary, "private question")
	require.Contains(t, m.screenSnapshot().Summary, "Change one")
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	m = next.(model)
	require.Same(t, original, m.info)
	require.Equal(t, "ordinary draft", m.input.Value())
	require.Equal(t, "private question", m.drawer.input.Value())
	m = m.closeInfo()
	require.NotContains(t, m.screenSnapshot().Summary, "ordinary draft")
	m = m.openInfo(newConfirm("Continue?", nil, "yes", "no", nil))
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyF6})
	require.False(t, next.(model).assistantVisible())
	require.Equal(t, confirmNo, next.(model).info.choice)
}

func TestAssistantActionMustFitAndBeConfirmed(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &stubAssistantRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m, _ = runAssistant(m, "Pause the build")
	defer m.assistant.cancel()
	request := assistantConfirmMsg{id: m.assistant.id, tool: "control_agent_session", args: `{"session_id":"build","action":"pause"}`, reply: make(chan bool, 1)}
	next, _ := m.Update(request)
	next, _ = next.Update(tea.WindowSizeMsg{Width: 36, Height: 8})
	m = next.(model)
	require.Contains(t, m.screen(), "Enlarge to review")
	key := tea.KeyPressMsg{Code: 'y', Mod: tea.ModCtrl}
	m, _ = m.assistantKey(key, true)
	require.Empty(t, request.reply)
	next, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 20})
	m = next.(model)
	require.Contains(t, m.screen(), "control_agent_session")
	require.Contains(t, m.screen(), `"session_id": "build"`)
	require.Contains(t, m.screen(), `"action": "pause"`)
	m, _ = m.assistantKey(key, false)
	require.Empty(t, request.reply)
	repeat := key
	repeat.IsRepeat = true
	m, _ = m.assistantKey(repeat, true)
	require.Empty(t, request.reply)
	m, _ = m.assistantKey(key, true)
	require.Len(t, request.reply, 1)
	require.True(t, <-request.reply)
	require.Nil(t, m.assistant.confirm)
	next, _ = m.Update(request)
	next, _ = next.Update(tea.KeyPressMsg{Code: tea.KeyEsc})
	require.Len(t, request.reply, 1)
	require.False(t, <-request.reply)
	require.Nil(t, next.(model).assistant.confirm)
}

func TestMeetingShortcutDoesNotStoreOrForwardInvite(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &stubAssistantRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	const invite = "/meeting https://meet.google.com/abc-defg-hij"
	m, cmd := m.submit(invite)
	require.Empty(t, m.history)
	require.Nil(t, m.assistant)
	require.NotContains(t, cmd().(outputMsg).text, "abc-defg")
	m, _ = m.openAssistant()
	m.drawer.input.SetValue(invite)
	m, cmd = m.assistantKey(tea.KeyPressMsg{Code: tea.KeyEnter}, true)
	require.Nil(t, cmd)
	require.Nil(t, m.assistant)
	require.Contains(t, m.screen(), "nullify meeting join")
	require.NotContains(t, m.screen(), "abc-defg")
}

func TestAssistantDictation(t *testing.T) {
	runner := &stubAssistantRunner{}
	opts := chatOnly(t)
	opts.Assistant = runner
	t.Setenv(topagent.EnvSTTCommand, "")
	m := newModel(context.Background(), opts, &backgroundWork{})
	fallback, cmd := m.runSlash("/assistant voice")
	require.Nil(t, cmd)
	require.Equal(t, "/assistant ", fallback.input.Value())
	require.Contains(t, fallback.hint, "NULLIFY_STT_CMD")

	t.Setenv(topagent.EnvSTTCommand, "unused")
	for _, tc := range []struct {
		name, draft, want string
		cancel            bool
	}{
		{"review", "", "/assistant list running jobs", false},
		{"preserve draft", "my work", "my work", false},
		{"ignore late result", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active, cmd := newModel(context.Background(), opts, &backgroundWork{}).runSlash("/talk voice")
			require.NotNil(t, cmd)
			require.NotNil(t, active.assistant)
			defer active.assistant.cancel()
			require.Contains(t, active.assistant.status, "Listening")
			done := assistantDoneMsg{id: active.assistant.id, answer: "list\nrunning jobs"}
			active.input.SetValue(tc.draft)
			if tc.cancel {
				next, _ := active.handleKey(tea.KeyPressMsg{Code: tea.KeyEsc})
				active = next.(model)
				require.Nil(t, active.assistant)
			}
			next, cmd := active.assistantFinished(done)
			require.Nil(t, cmd)
			final := next.(model)
			require.Nil(t, final.assistant)
			require.Equal(t, tc.want, final.input.Value())
			require.Empty(t, runner.prompts)
		})
	}
}

func TestLinkedAgentBroadcastRequiresLinkedTab(t *testing.T) {
	m := newModel(t.Context(), chatOnly(t), &backgroundWork{})
	linked := FleetAgent{ID: "linked:server", Target: FleetTargetLinked, Status: FleetStatusRunning}
	sandbox := FleetAgent{ID: "sandbox:build", Target: FleetTargetSandbox, Status: FleetStatusRunning}
	m.fleet.remote = []FleetAgent{linked, sandbox}
	require.Equal(t, []FleetAgent{sandbox}, m.filteredRunningRemoteFleetAgents())
	next, _ := m.fleetOverlayKey("6")
	m = next.(model)
	require.Equal(t, []FleetAgent{linked}, m.filteredFleetAgents())
	require.Equal(t, []FleetAgent{linked}, m.filteredRunningRemoteFleetAgents())
}

func TestAssistantClientShortcuts(t *testing.T) {
	for _, mod := range []tea.KeyMod{tea.ModCtrl, tea.ModCtrl | tea.ModShift, tea.ModSuper | tea.ModShift, tea.ModMeta | tea.ModShift, tea.ModCtrl | tea.ModShift | tea.ModCapsLock} {
		k := tea.KeyPressMsg{Code: tea.KeySpace, Mod: mod}
		t.Run(k.String(), func(t *testing.T) {
			opts := chatOnly(t)
			opts.Assistant = &testVoiceRunner{}
			m := newModel(t.Context(), opts, &backgroundWork{})
			m.input.SetValue("pending chat")
			m = m.openInfo(newPager("Status", []string{"Build"}))
			original := m.info
			press := func(key tea.KeyPressMsg) {
				next, _ := m.Update(key)
				m = next.(model)
			}
			press(k)
			require.True(t, m.assistantVisible())
			require.True(t, m.View().KeyboardEnhancements.ReportEventTypes)
			m.drawer.input.SetValue("pending question")
			repeat := k
			repeat.IsRepeat = true
			press(repeat)
			require.True(t, m.voiceConsentPending())
			press(repeat)
			require.Nil(t, m.voice.cancel)
			require.True(t, m.assistantVisible())
			press(tea.KeyPressMsg{Code: tea.KeyEsc})
			require.False(t, m.voiceConsentPending())
			press(repeat)
			require.False(t, m.assistantVisible())
			require.False(t, m.voiceConsentPending())
			press(tea.KeyPressMsg{Code: tea.KeyF8})
			require.Nil(t, m.voice.cancel)
			require.Same(t, original, m.info)
			require.Equal(t, "pending chat", m.input.Value())
			press(k)
			require.Equal(t, "pending question", m.drawer.input.Value())
			press(k)
			require.Equal(t, mod&tea.ModShift == 0, m.assistantVisible())
			m.closeAssistant()
			m = m.closeInfo()
			m = m.openInfo(newConfirm("Continue?", nil, "yes", "no", nil))
			press(k)
			press(repeat)
			require.False(t, m.assistantVisible())
			require.False(t, m.voiceConsentPending())
			require.Equal(t, confirmNo, m.info.choice)
		})
	}
}

func TestAssistantPlainSpaceAndVoice(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &testVoiceRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	press := func(key tea.KeyPressMsg) {
		next, _ := m.Update(key)
		m = next.(model)
	}
	press(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	require.Equal(t, " ", m.input.Value())
	require.False(t, m.assistantVisible())
	press(tea.KeyPressMsg{Code: tea.KeySpace, Mod: tea.ModCtrl})
	m.drawer.input.SetValue("do not send")
	voice := tea.KeyPressMsg{Code: 'v', Mod: tea.ModAlt}
	press(voice)
	press(voice)
	require.True(t, m.voiceConsentPending())
	require.Nil(t, m.voice.cancel)
	press(tea.KeyPressMsg{Code: tea.KeyF8, IsRepeat: true})
	require.Nil(t, m.voice.cancel)
	press(tea.KeyPressMsg{Code: tea.KeyF8})
	require.NotNil(t, m.voice.cancel)
	press(voice)
	require.Nil(t, m.voice.cancel)
	require.Equal(t, "do not send", m.drawer.input.Value())
}

func TestAssistantFleetShortcutWhileEditing(t *testing.T) {
	opts := chatOnly(t)
	opts.Assistant = &stubAssistantRunner{}
	m := newModel(t.Context(), opts, &backgroundWork{})
	m.width, m.height = 80, 24
	m.fleet.remote = []FleetAgent{{ID: "sandbox:build", Target: FleetTargetSandbox, Status: FleetStatusRunning}}
	m, _ = m.openAssistant()
	m.drawer.input.SetValue("first second")
	m.drawer.input.MoveToBegin()
	require.Contains(t, m.footerView(), "/agents")

	key := tea.KeyPressMsg{Code: 'f', Mod: tea.ModAlt}
	next, _ := m.Update(key)
	m = next.(model)
	require.True(t, m.assistantVisible())
	require.Equal(t, len("first"), m.drawer.input.Column())
	repeat := key
	repeat.IsRepeat = true
	next, _ = m.Update(repeat)
	m = next.(model)
	require.Equal(t, len("first second"), m.drawer.input.Column())

	m.drawer.input.Reset()
	require.Contains(t, m.footerView(), "Alt+F agents")
	next, _ = m.Update(key)
	require.False(t, next.(model).assistantVisible())
	next, _ = next.Update(repeat)
	require.NotNil(t, next.(model).info)
	require.Equal(t, infoFleet, next.(model).info.kind)
}
