package tui

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"charm.land/bubbles/v2/textarea"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/atotto/clipboard"
	"github.com/charmbracelet/x/ansi"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/history"
	"github.com/nullify-platform/cli/internal/localtools"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

const (
	actionTimeout = 15 * time.Second
	keyGuard      = 400 * time.Millisecond
	// heldKeyGuard replaces keyGuard after an open panel ignored a typed key, because the user may still be typing.
	heldKeyGuard    = 1500 * time.Millisecond
	doubleEscWindow = 600 * time.Millisecond
	exitArmWindow   = 2 * time.Second
	userOutputBytes = 8 * 1024
	spinnerInterval = 100 * time.Millisecond
	// userResultsBytes is how much output of all "!" commands together the next prompt sends.
	userResultsBytes = 4 * userOutputBytes
	// userCommandTimeout is the longest time a command typed after "!" runs.
	userCommandTimeout = 10 * time.Minute
	// reopeningHint is shown when the user asks for another chat while one opens.
	reopeningHint = "Wait for the chat to open."
)

// connState is the state of the chat connection, shown in the footer.
type connState int

const (
	connConnected connState = iota
	connReconnecting
	connDisconnected
)

type model struct {
	ctx         context.Context
	openErr     error
	trustChoice int
	generation  int
	scrollback  transcriptBuffer
	ideWatch    int // the number of the current editor selection watch
	opts        Options
	log         *logger.Logger
	rt          *backgroundWork
	render      *transcript.Renderer
	theme       transcript.Theme
	now         func() time.Time

	session ChatSession
	chatID  string
	state   transcript.State

	width, height int
	welcomed      bool
	input         textarea.Model

	conn        connState
	connAttempt int
	connMax     int
	// reopening is set while a session opens in place of the current one.
	reopening bool

	localOn   bool
	offReason string
	trust     *choicePanel

	localPanel  *localApproval
	askQueue    []askMsg
	serverQueue []chat.PendingActionFrame
	serverPanel *choicePanel
	// deferred are the approvals that the user left for later while an agent's turn waits for them. /approvals opens
	// them again.
	deferred []chat.PendingActionFrame

	overlay         overlay
	home            homeState
	helpQuery       string
	helpTab         int
	helpTop         int
	picker          *sessionPicker
	historyRequest  int
	startingChat    bool
	completions     []string
	choice          int
	pointer         pointerState
	nativeSelection bool

	calls        []chat.LocalToolCallFrame
	running      *runningCall
	runningCalls []*runningCall
	previews     map[string]localtools.Preview
	progress     string
	spinner      int
	ticking      bool
	// userCommands are the results of "!" commands that the next prompt sends, oldest first.
	userCommands []string
	userRun      *userRun

	hint      string
	hintUntil time.Time
	// lastKey is when the user last typed a key or a panel last opened.
	lastKey time.Time
	// typingHeld is set when the open panel ignored a typed key.
	typingHeld bool
	lastEsc    time.Time
	lastCtrlC  time.Time

	history    []string
	historyPos int
	// historyStore keeps the prompt history of the project across sessions. It is nil when StateDir is empty.
	historyStore *history.Store
	search       *historySearch
	files        []string
	filesLoading bool
	// roots are the folders that @ completion lists, the working folder first.
	roots    []string
	quitting bool

	// queue holds the prompts that the user sent while a reply ran. They are sent in order when it ends.
	queue []queuedPrompt
	// hookPending is set while the UserPromptSubmit hook of a prompt runs.
	hookPending bool

	edit editState

	agentJobs  []*agentJob
	fleet      fleetState
	tasks      []*shellTask
	nextTaskID int

	checklist     []checkItem
	showChecklist bool

	stats         sessionStats
	exported      []transcript.Item
	exportBytes   int
	exportTrimmed bool

	info *infoPanel
	// waitingInfo are result panels that wait until the open question or list closes.
	waitingInfo []*infoPanel
	cmds        []slashCommand
	external    []externalRun
	externalID  int
	assistant   *assistantRun
	assistantID int
	drawer      assistantDrawer
	voice       voiceState
	submission  int

	prefs       preferences
	personaMode auth.PersonaMode
	status      statusLine
	cache       *renderCache
	// writeClipboard copies text to the clipboard.
	writeClipboard func(string) error

	// memorySent is set once the project instructions went with a message of this chat.
	memorySent bool
	// review is the review turn that runs, or nil.
	review *activeReview
}

type runningCall struct {
	call     chat.LocalToolCallFrame
	cancel   context.CancelFunc
	progress string
}

func (m model) baseCtx() context.Context {
	if m.ctx != nil {
		return m.ctx
	}
	return context.Background()
}

func (m model) hasRunningCalls() bool {
	return len(m.runningCalls) > 0 || m.running != nil
}

func (m *model) syncRunningHead() {
	if len(m.runningCalls) > 0 {
		m.running = m.runningCalls[0]
		m.progress = m.running.progress
	} else {
		m.running = nil
		m.progress = ""
	}
}

func (m *model) openNextAskPanel() {
	if m.localPanel != nil || len(m.askQueue) == 0 {
		return
	}
	next := m.askQueue[0]
	m.askQueue = m.askQueue[1:]
	m.localPanel = newLocalApproval(next.prompt, next.reply, m.opts.IDE)
	m.lastKey, m.typingHeld = m.now(), false
	if next.callID != "" {
		m.previews[next.callID] = next.prompt.Preview
	} else if m.running != nil {
		m.previews[m.running.call.CallID] = next.prompt.Preview
	}
}

// userRun is a command that the user typed after "!" and that still runs in the foreground.
type userRun struct {
	id      int
	command string
	cancel  context.CancelFunc
}

type overlay int

const (
	overlayNone overlay = iota
	overlayShortcuts
	overlayHelp
	overlayPicker
)

func newChatInput(theme transcript.Theme, placeholder string) textarea.Model {
	ta := textarea.New()
	ta.ShowLineNumbers = false
	ta.Prompt = ""
	ta.CharLimit = 0
	ta.MaxHeight = 10
	ta.MaxContentHeight = chat.MaxMessageBytes
	ta.DynamicHeight = true
	ta.MinHeight = 1
	styles := textarea.DefaultStyles(true)
	styles.Focused.CursorLine = lipgloss.NewStyle()
	styles.Focused.Placeholder = theme.Muted
	styles.Cursor.Blink = false
	ta.SetStyles(styles)
	ta.KeyMap.InsertNewline.SetKeys("shift+enter", "alt+enter", "ctrl+j")
	ta.Placeholder = cmp.Or(chat.SafeLine(placeholder), "Ask Nullify or type / for commands")
	ta.Focus()

	return ta
}

// newModel returns the model of a chat. It writes log lines to the logger of ctx.
func newModel(ctx context.Context, opts Options, rt *backgroundWork) model {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	theme := transcript.NewTheme(opts.Color)

	ta := newChatInput(theme, opts.Placeholder)

	m := model{
		ctx:         ctx,
		opts:        opts,
		log:         logger.L(ctx),
		rt:          rt,
		theme:       theme,
		render:      &transcript.Renderer{Theme: theme},
		now:         opts.Now,
		session:     opts.Session,
		state:       newState(opts.Session),
		input:       ta,
		personaMode: opts.PersonaMode,
		cache:       &renderCache{},

		previews:  map[string]localtools.Preview{},
		offReason: opts.Local.OffReason,
		localOn:   opts.Local.Runner != nil && opts.Local.TrustRoot == "" && opts.Local.OffReason == "",
		width:     80,
		height:    24,
	}
	if opts.Session != nil {
		m.chatID = opts.Session.ChatID()
	}
	if (opts.Local.Runner != nil || opts.Connect != nil) && opts.Local.TrustRoot != "" && opts.Local.OffReason == "" {
		m.trust = newTrustPanel(opts.Local.TrustRoot, opts.Repo.Root != "")
		m.lastKey = opts.Now()
	}
	if opts.Connect != nil {
		return m
	}
	m.memorySent = opts.Resumed
	m.writeClipboard = clipboard.WriteAll
	m.roots = []string{opts.Cwd}
	m.stats.started = opts.Now()
	return m.loadState()
}

// Init starts reading session events.
func (m model) Init() tea.Cmd {
	if m.opts.Connect != nil {
		return m.rt.track(func() tea.Msg {
			opts, err := m.opts.Connect(m.ctx)
			msg := connectedMsg{opts: opts, err: err}
			if opts.Session != nil {
				msg.release = context.AfterFunc(m.ctx, opts.Session.Close)
			}
			return msg
		})
	}
	return m.waitEvent()
}

// Messages from commands and background work.
type (
	sessionEventMsg struct {
		session ChatSession
		event   chat.Event
	}
	sessionClosedMsg struct{ session ChatSession }
	sendDoneMsg      struct {
		body      string
		requestID string
		chatID    string
		err       error
		// notice says why the editor context was not sent, or is "".
		notice string
	}
	actionDoneMsg struct {
		label string
		err   error
	}
	localDoneMsg struct {
		call   chat.LocalToolCallFrame
		result localtools.Result
	}
	resultPostedMsg struct {
		callID string
		ran    bool
		err    error
	}
	progressMsg struct {
		callID string
		line   string
	}
	askMsg struct {
		callID string
		prompt localtools.Prompt
		reply  chan localtools.Answer
	}
	closeAskMsg struct {
		reply chan localtools.Answer
	}
	userCommandMsg struct {
		id      int
		command string
		result  localtools.Result
	}
	tickMsg      struct{}
	printLineMsg struct{ text string }
	reopenedMsg  struct {
		release func() bool
		resumed bool
		session ChatSession
		history []chat.HistoryMessage
		err     error
		clear   bool
	}
	sessionsMsg struct {
		SessionUpdate
		picker    *sessionPicker
		tokens    []string
		nextToken string
		here      map[string]bool
		updates   <-chan SessionUpdate
		done      bool
	}
	approvalsMsg struct {
		chatID  string
		actions []chat.ChatAction
		err     error
		// resumed is set when a resumed chat read the actions by itself.
		resumed bool
	}
	historyProbeMsg struct {
		requestID string
		probe     chat.HistoryProbe
		err       error
	}
	newChatMsg struct {
		chatID string
		err    error
	}
)

func (m model) waitEvent() tea.Cmd {
	session := m.session
	if session == nil {
		return nil
	}
	return func() tea.Msg {
		ev, ok := <-session.Events()
		if !ok {
			return sessionClosedMsg{session: session}
		}
		return sessionEventMsg{session: session, event: ev}
	}
}

// Update handles one message.
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.opts.Connect != nil {
		return m.updateOpening(msg)
	}
	switch msg := msg.(type) {
	case initConfirmedMsg:
		return runInit(m, msg.args)
	case tea.MouseMsg:
		if m.assistantVisible() {
			return m, nil
		}
		editing := m.pointer.input
		var mouseCmd tea.Cmd
		m, mouseCmd = m.mouse(msg)
		if _, released := msg.(tea.MouseReleaseMsg); released && editing {
			return m, tea.Batch(mouseCmd, m.refreshCompletions())
		}
		return m, mouseCmd
	case outputMsg:
		if msg.chatID == m.chatID && msg.generation == m.generation {
			m.scrollback.append(msg, m.render, m.mainWidth())
		}
		return m, nil
	case tea.WindowSizeMsg:
		oldMain := m.mainWidth()
		wasFleetActive := m.fleetAutoRefreshActive()
		m.width, m.height = msg.Width, msg.Height
		newMain := m.mainWidth()
		nowFleetActive := m.fleetAutoRefreshActive()
		if oldMain != newMain {
			m.scrollback.resizeViewport(m.render, newMain, msg.Height)
		}
		if m.localPanel != nil {
			m.localPanel.top = 0
		}
		if m.serverPanel != nil {
			m.serverPanel.top = 0
		}
		m.resizeInput()
		var fleetCmd tea.Cmd
		switch {
		case wasFleetActive && !nowFleetActive:
			m.stopFleetTick()
		case !wasFleetActive && nowFleetActive:
			m.stopFleetTick()
			fleetCmd = m.refreshFleet()
		}
		if !m.welcomed && m.trust == nil {
			next, startCmd := m.start()
			if fleetCmd != nil {
				return next, tea.Batch(startCmd, fleetCmd)
			}
			return next, startCmd
		}
		return m, fleetCmd
	case tea.KeyPressMsg:
		return m.handleKey(msg)
	case tea.PasteMsg:
		m.cancelVoiceConsent()
		if m.assistantVisible() {
			m.lastKey = m.now()
			return m.editAssistant(msg)
		}
		m.pointer = pointerState{}
		m.hint = ""
		m.lastKey = m.now()
		switch {
		case m.info != nil && m.info.kind == infoFleet && m.fleet.promptMode != fleetPromptNone:
			m.insertFleetPromptText(msg.Content)
			return m, nil
		case m.trust != nil || m.localPanel != nil || m.serverPanel != nil || m.info != nil:
			return m, nil
		case m.overlay == overlayHelp:
			return m, nil
		case m.overlay == overlayPicker:
			m.picker.touched = true
			m.picker.filter(m.picker.query + chat.SafeLine(msg.Content))
			return m, nil
		case m.search != nil:
			m.search.query += chat.SafeLine(msg.Content)
			m.search.match = m.findMatch(m.search.query, len(m.history)-1)
			return m, nil
		}
		m.pushUndo(m.snapshot())
		m.edit.typing = false
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		m.historyPos = len(m.history)
		return m, tea.Batch(cmd, m.refreshCompletions())
	case sessionEventMsg:
		if msg.session != m.session {
			return m, nil
		}
		next, cmd := m.handleSessionEvent(msg.event)
		return next, tea.Batch(cmd, next.waitEvent())
	case sessionClosedMsg:
		return m, nil
	case sendDoneMsg:
		if msg.chatID != m.chatID {
			return m, nil
		}
		if turn := m.state.Turn; turn != nil && msg.requestID == turn.RequestID && msg.body != "" {
			current := *turn
			current.Body = msg.body
			m.state.Turn = &current
		}
		var notice tea.Cmd
		if msg.notice != "" {
			notice = m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeDim, Text: msg.notice}, m.mainWidth()))
		}
		if msg.err == nil {
			return m, tea.Batch(notice, m.recordChat(msg.chatID))
		}
		return m.reduce(transcript.SendFailed{RequestID: msg.requestID, Err: msg.err})
	case actionDoneMsg:
		if msg.err == nil {
			return m, nil
		}
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: msg.label + ": " + msg.err.Error()}, m.mainWidth()))
	case localDoneMsg:
		return m.localDone(msg)
	case resultPostedMsg:
		return m.reduce(transcript.ResultPosted{CallID: msg.callID, Ran: msg.ran, Err: msg.err})
	case progressMsg:
		line := chat.SafeLine(msg.line)
		for _, rc := range m.runningCalls {
			if rc.call.CallID == msg.callID {
				rc.progress = line
			}
		}
		if m.running != nil && m.running.call.CallID == msg.callID {
			m.progress = line
		}
		return m, nil
	case askMsg:
		if m.localPanel != nil {
			m.askQueue = append(m.askQueue, msg)
			return m, nil
		}
		m.localPanel = newLocalApproval(msg.prompt, msg.reply, m.opts.IDE)
		m.lastKey, m.typingHeld = m.now(), false
		if msg.callID != "" {
			m.previews[msg.callID] = msg.prompt.Preview
		} else if m.running != nil {
			m.previews[m.running.call.CallID] = msg.prompt.Preview
		}
		return m, nil
	case closeAskMsg:
		if m.localPanel != nil && m.localPanel.reply == msg.reply {
			if m.localPanel.cancelReview != nil {
				m.localPanel.cancelReview()
			}
			m.localPanel = nil
			m.openNextAskPanel()
		} else {
			m.askQueue = slices.DeleteFunc(m.askQueue, func(a askMsg) bool { return a.reply == msg.reply })
		}
		return m, nil
	case ideConnectedMsg:
		return m.ideConnected(msg)
	case ideChangedMsg:
		return m.ideChanged(msg)
	case ideDiffMsg:
		return m.ideDiffDone(msg)
	case userCommandMsg:
		return m.userCommandDone(msg)
	case tickMsg:
		if m.state.Turn == nil && !m.hasRunningCalls() {
			m.ticking = false
			return m, nil
		}
		m.spinner++
		next, cmd := m.reduce(transcript.Tick{At: m.now(), LocalBusy: m.hasRunningCalls() || m.agentBusy()})
		return next, tea.Batch(cmd, tea.Tick(spinnerInterval, func(time.Time) tea.Msg { return tickMsg{} }))
	case printLineMsg:
		return m, m.println(msg.text)
	case reopenedMsg:
		return m.reopened(msg)
	case historyPageMsg:
		return m.historyPageLoaded(msg)
	case homeLoadedMsg:
		if msg.id == m.home.id && msg.index >= 0 && msg.index < len(m.home.rows) {
			m.home.rows[msg.index].summary = msg.summary
		}
		return m, nil
	case homeWidgetsMsg:
		if msg.id == m.home.id {
			m.home.widgets = msg.widgets
		}
		return m, nil
	case budgetMsg:
		return m.budgetLoaded(msg)
	case fleetLoadedMsg:
		return m.fleetLoaded(msg)
	case fleetTickMsg:
		return m.fleetTick(msg)
	case fleetActionMsg:
		return m.fleetActionDone(msg)
	case fleetAttachMsg:
		return m.fleetAttached(msg)
	case fleetDiffMsg:
		return m.fleetDiffLoaded(msg)
	case sessionsMsg:
		return m.sessionsLoaded(msg)
	case approvalsMsg:
		return m.approvalsLoaded(msg)
	case generalMsg:
		return m.generalLoaded(msg)
	case newChatMsg:
		return m.newChatStarted(msg)
	case historyProbeMsg:
		return m.reduce(transcript.HistoryProbed{RequestID: msg.requestID, Probe: msg.probe, Err: msg.err, At: m.now()})
	case reviewPreparedMsg:
		return m.reviewPrepared(msg)
	case editorDoneMsg:
		if msg.err == nil {
			return m, nil
		}
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: "The editor did not run: " + chat.SafeLine(msg.err.Error())}, m.mainWidth()))
	case modeSavedMsg:
		if msg.err != nil {
			return m, m.notice(transcript.NoticeError, "Persona mode applies to this session only: "+chat.SafeLine(msg.err.Error()))
		}
		return m, nil
	case prefsSavedMsg:
		if msg.err != nil {
			return m, m.notice(transcript.NoticeError, msg.context+": "+chat.SafeLine(msg.err.Error()))
		}
		return m, nil
	case filesMsg:
		m.filesLoading = false
		m.files = msg.files
		return m, m.refreshCompletions()
	case promptHookMsg:
		return m.promptHookDone(msg)
	case stopHookMsg:
		return m.stopHookDone(msg)
	case historySavedMsg:
		return m.historySaved(msg)
	case postureMsg:
		return m.postureLoaded(msg)
	case customStatusMsg:
		return m.customStatusLoaded(msg)
	case workDoneMsg:
		return m.workDone(msg)
	case externalUpdateMsg:
		return m.externalUpdated(msg), nil
	case externalDoneMsg:
		next, cmd := m.externalDone(msg)
		nm := next.(model)
		if msg.err == nil && nm.opts.Fleet != nil && (msg.name == "sandbox" || msg.name == "daemon") {
			return nm, tea.Batch(cmd, nm.refreshFleet())
		}
		return nm, cmd
	case textDoneMsg:
		return m.textDone(msg)
	case diffMsg:
		return m.diffLoaded(msg)
	case rewoundMsg:
		return m.rewound(msg)
	case restoreMsg:
		return m.restoreConfirmed(msg)
	case agentStepMsg:
		return m.agentStepDone(msg)
	case btwMsg:
		return m.btwAnswered(msg)
	case doctorMsg:
		return m.doctorDone(msg)
	case promptEditedMsg:
		return m.promptEdited(msg)
	case voicePromptExpiredMsg:
		return m, nil
	case voiceMsg:
		return m.handleVoice(msg)
	case assistantConfirmMsg:
		if m.assistant == nil || m.assistant.id != msg.id {
			msg.reply <- false
			return m, nil
		}
		m.assistant.confirm = &msg
		m.lastKey = m.now()
		return m.openAssistant()
	case assistantStatusMsg:
		return m.assistantStatusUpdated(msg), nil
	case assistantDoneMsg:
		return m.assistantFinished(msg)
	case uiReadScreenMsg:
		msg.reply <- m.screenSnapshot()
		return m, nil
	case uiNavigateViewMsg:
		next, cmd, err := m.navigateView(msg.view)
		msg.reply <- uiNavigateResult{snapshot: next.screenSnapshot(), err: err}
		return next, cmd
	case uiRunSlashMsg:
		next, cmd, out, err := m.runAgentSlashCommand(msg.command)
		msg.reply <- uiSlashResult{output: out, err: err}
		return next, cmd
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// start prints the welcome header and sends the first prompt, once the screen size is known.
func (m model) start() (tea.Model, tea.Cmd) {
	m.welcomed = true
	m.loadHistory(m.opts.History)
	m.opts.History = nil
	var home tea.Cmd
	if !m.opts.Resumed && len(m.scrollback.lines) == 0 && m.opts.Prompt == "" {
		home = m.refreshHomeWithExtras(false)
	}
	var cmds []tea.Cmd
	for _, info := range m.opts.Info {
		cmds = append(cmds, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeDim, Text: chat.SafeLine(info)}, m.mainWidth())))
	}
	for _, notice := range m.prefs.notices {
		cmds = append(cmds, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: notice}, m.mainWidth())))
	}
	m.prefs.notices = nil
	if m.opts.Resumed {
		cmds = append(cmds, m.loadApprovals(true))
	}
	if m.opts.ConnectIDE {
		var connect tea.Cmd
		m, connect = runIDE(m, "")
		cmds = append(cmds, connect)
	}
	refresh := tea.Batch(home, m.refreshStatus())
	startup := tea.Batch(cmds...)
	pending := m.queue
	m.queue = nil
	if strings.TrimSpace(m.opts.Prompt) != "" {
		pending = append([]queuedPrompt{{text: m.opts.Prompt}}, pending...)
	}
	if len(pending) > 0 {
		if session, ok := m.session.(interface{ AwaitingAnswer() bool }); ok && session.AwaitingAnswer() {
			m.queue = pending
			m = m.restoreQueue()
			m.setHint("The agent is waiting for an answer. Review your draft before sending.")
			return m, tea.Batch(refresh, startup)
		}
		steps := []tea.Cmd{startup}
		for _, prompt := range pending {
			var cmd tea.Cmd
			m, cmd = m.submit(prompt.text)
			steps = append(steps, cmd)
		}
		return m, tea.Batch(refresh, tea.Sequence(steps...))
	}
	return m, tea.Batch(refresh, startup)
}

func (m model) handleSessionEvent(ev chat.Event) (model, tea.Cmd) {
	switch ev := ev.(type) {
	case chat.Connected:
		m.conn = connConnected
		if ev.Resumed && !ev.Planned && !ev.Replayed {
			next, cmd := m.reduce(transcript.Dropped{})
			return next.(model), cmd
		}
		return m, nil
	case chat.Reconnecting:
		m.conn, m.connAttempt, m.connMax = connReconnecting, ev.Attempt, ev.Max
		m.log.Debug("chat reconnecting", logger.Int("attempt", ev.Attempt), logger.Err(ev.Err))
		return m, nil
	case chat.Fatal:
		m.conn = connDisconnected
		m.log.Warn("chat connection lost", logger.Err(ev.Err))
		next, cmd := m.reduce(transcript.Dropped{Lost: true})
		nm := next.(model)
		return nm, tea.Batch(cmd, nm.println(nm.render.Render(transcript.NoticeItem{
			Kind: transcript.NoticeError,
			Text: chat.Sentence(ev.Err.Error()) + ". Type /reconnect to connect again.",
		}, nm.mainWidth())))
	case chat.ClockSkew:
		m.log.Warn("local clock differs from the server clock", logger.String("offset", ev.Offset.String()))
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: chat.ClockSkewNotice}, m.mainWidth()))
	case chat.FrameEvent:
		m.trackSubtasks(ev.Frame)
		next, cmd := m.reduce(transcript.Received{Frame: ev.Frame, At: m.now()})
		return next.(model), cmd
	default:
		return m, nil
	}
}

// reduce applies an event to the transcript state and turns the effects into commands. When the review turn ends, it
// prints the review.
func (m model) reduce(ev transcript.Event) (tea.Model, tea.Cmd) {
	before := m.state.Turn
	state, effects := transcript.Reduce(m.state, ev)
	m.state = state

	var cmds []tea.Cmd
	for _, effect := range effects {
		var cmd tea.Cmd
		m, cmd = m.apply(effect)
		cmds = append(cmds, cmd)
	}
	if m.review != nil && (m.state.Turn == nil || m.state.Turn.RequestID != m.review.requestID) {
		var cmd tea.Cmd
		m, cmd = m.finishReview()
		cmds = append(cmds, cmd)
	}
	if before != nil && m.state.Turn == nil {
		var cmd tea.Cmd
		m, cmd = m.turnEnded(before)
		cmds = append(cmds, cmd)
	}
	return m, tea.Sequence(cmds...)
}

func (m model) apply(effect transcript.Effect) (model, tea.Cmd) {
	switch e := effect.(type) {
	case transcript.Print:
		m.keep(e.Item)
		msg := outputMsg{chatID: m.chatID, generation: m.generation, item: e.Item, text: m.render.Render(e.Item, m.mainWidth())}
		return m, func() tea.Msg { return msg }
	case transcript.RunLocal:
		m.calls = append(m.calls, e.Call)
		return m.startNextCall()
	case transcript.PostResult:
		return m, m.postResult(e)
	case transcript.CancelTurn:
		return m, m.cancelTurn(e.RequestID)
	case transcript.StopLocal:
		m.calls = nil
		for _, rc := range m.runningCalls {
			rc.cancel()
		}
		if m.running != nil {
			m.running.cancel()
		}
		return m, nil
	case transcript.AskServer:
		m.serverQueue = append(m.serverQueue, e.Action)
		m.openNextServerPanel()
		return m, nil
	case transcript.Settled:
		settled := func(a chat.PendingActionFrame) bool { return a.ActionID == e.ActionID }
		m.serverQueue = slices.DeleteFunc(m.serverQueue, settled)
		m.deferred = slices.DeleteFunc(m.deferred, settled)
		if m.serverPanel != nil && m.serverPanel.action.ActionID == e.ActionID {
			m.serverPanel = nil
			m.openNextServerPanel()
		}
		return m, nil
	case transcript.Reconnect:
		m.log.Warn("no chat frame for too long; connecting again")
		m.session.Reconnect()
		return m, nil
	case transcript.Stalled:
		m.log.Warn("no chat frame during a reply for too long; the reply was stopped",
			logger.String("chatId", m.chatID), logger.String("requestId", e.RequestID))
		text := fmt.Sprintf("%s Chat %s, request %s. Details are in %s.", transcript.StalledText, m.chatID, e.RequestID, homeRelative(m.opts.LogPath))
		return m, m.println(m.render.Render(transcript.NoticeItem{Kind: transcript.NoticeError, Text: text}, m.mainWidth()))
	case transcript.ProbeHistory:
		return m, m.probeHistory(e)
	case transcript.Debug:
		m.log.Debug(e.Message, logger.String("callId", e.CallID), logger.Err(e.Err))
		return m, nil
	default:
		return m, nil
	}
}

// probeHistory reads the chat history for a quiet turn when a history API is available. Review turns use tool results.
func (m model) probeHistory(e transcript.ProbeHistory) tea.Cmd {
	if m.opts.API == nil || m.review != nil && m.review.requestID == e.RequestID {
		return nil
	}
	api, chatID, sentAt, measured, parent := m.opts.API, m.chatID, e.SentAt.Add(m.session.ClockOffset()), m.session.ClockMeasured(), m.baseCtx()
	m.log.Debug("no chat frame for a while; reading the chat history", logger.String("requestId", e.RequestID))
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		history, err := api.History(ctx, chatID, 20)
		if err != nil {
			return historyProbeMsg{requestID: e.RequestID, err: err}
		}
		return historyProbeMsg{requestID: e.RequestID, probe: chat.FindReply(history, e.Body, sentAt, measured)}
	})
}

func (m model) println(text string) tea.Cmd {
	if text == "" {
		return nil
	}
	msg := outputMsg{chatID: m.chatID, generation: m.generation, text: text}
	return func() tea.Msg { return msg }
}

// wrapLines wraps each line of text that is wider than width at word boundaries, so the terminal does not cut a word
// in two. A wrapped line keeps its indent on every row, unless the indent takes half the width or more. A word wider
// than a row is cut.
func wrapLines(text string, width int) string {
	if width <= 0 {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if ansi.StringWidth(line) <= width {
			continue
		}
		body := strings.TrimLeft(line, " ")
		indent := line[:len(line)-len(body)]
		if 2*len(indent) >= width {
			indent, body = "", line
		}
		lines[i] = indent + strings.ReplaceAll(ansi.Wrap(body, width-len(indent), " "), "\n", "\n"+indent)
	}
	return strings.Join(lines, "\n")
}

// submit sends a user message, or runs a slash or shell command. An empty input sends the next queued prompt when no
// reply runs.
func (m model) submit(text string) (model, tea.Cmd) {
	text = strings.TrimRight(text, "\n")
	trimmed := strings.TrimSpace(text)
	m.scrollback.offset = 0
	if trimmed == "" {
		if m.state.Turn == nil && !m.hookPending && len(m.queue) > 0 {
			return m.sendNextQueued()
		}
		return m, nil
	}
	if m.reopening || m.startingChat {
		m.input.SetValue(text)
		m.setHint(reopeningHint)
		return m, nil
	}
	if meetingInvocation(trimmed) {
		return runMeeting(m, "")
	}
	if strings.HasPrefix(trimmed, "/assistant ") || strings.HasPrefix(trimmed, "/talk ") || strings.HasPrefix(trimmed, "/voice ") {
		return m.runSlash(trimmed)
	}
	m.home.open = false
	m.submission++
	save := m.addHistory(trimmed)

	var next model
	var cmd tea.Cmd
	switch {
	case strings.HasPrefix(trimmed, "/") && !strings.Contains(trimmed, "\n"):
		next, cmd = m.runSlash(trimmed)
	case strings.HasPrefix(trimmed, "/") && m.isCommand(trimmed):
		m.input.SetValue(text)
		m.setHint("A command must be on one line. Type it on its own to run it.")
		next = m
	case strings.HasPrefix(trimmed, "!"):
		next, cmd = m.runUserCommand(strings.TrimSpace(strings.TrimPrefix(trimmed, "!")))
	default:
		next, cmd = m.sendPrompt(text, text)
	}
	return next, tea.Batch(save, cmd)
}

// deliver sends text as a new turn. display is what the transcript shows. hookContext is the extra text that a
// UserPromptSubmit hook gave, or empty.
func (m model) deliver(display, text, hookContext string) (model, tea.Cmd) {
	message := chat.Message{RequestID: ulid.Make().String(), Text: text}
	if hookContext != "" {
		message.Text += HookContextBlock(hookContext)
	}
	var notices []tea.Cmd
	room := m.messageRoom(message.Text)
	var instructions string
	if m.localOn && !m.memorySent && (!isAgent(m.session) || m.isGateway()) {
		memory, err := chat.LoadProjectMemory(m.memoryRoot(), m.opts.Cwd)
		if err != nil {
			m.log.Warn("project instructions not read", logger.Err(err))
			notices = append(notices, m.notice(transcript.NoticeError, "Some project instructions could not be read: "+chat.SafeLine(err.Error())))
		}
		block := memory.Block()
		size := len(block) + len("\n\n")
		switch {
		case block == "":
			m.memorySent = true
		case size > room:
			notices = append(notices, m.notice(transcript.NoticeError, "The project instructions did not fit in this message. Nullify gets them with the next one."))
		default:
			m.memorySent = true
			m.stats.memoryFiles, m.stats.memoryBytes = len(memory.Files), len(block)
			instructions = block
			room -= size
		}
	}
	if len(m.userCommands) > 0 {
		results := resultsThatFit(m.userCommands, room)
		if len(results) < len(m.userCommands) {
			notices = append(notices, m.notice(transcript.NoticeError, "Some command results did not fit in this message, so it does not hold them."))
		}
		message.Text = strings.Join(append(slices.Clone(results), message.Text), "\n\n")
		m.userCommands = nil
	}
	message.Text = chat.WithProjectMemory(message.Text, instructions)
	m.stats.messages++
	m.stats.bytes += len(message.Text)
	m.checklist = nil

	next, cmd := m.startTurn(display, message, false, nil)
	return next, tea.Sequence(append(notices, cmd)...)
}

// resultsThatFit returns the newest of results that fit in limit bytes, each with the blank line that follows it.
func resultsThatFit(results []string, limit int) []string {
	for i, result := range slices.Backward(results) {
		if limit -= len(result) + len("\n\n"); limit < 0 {
			return results[i+1:]
		}
	}
	return results
}

// memoryRoot is the folder where the project instructions start: the repository root, or the working folder.
func (m model) memoryRoot() string {
	if m.opts.Folder != "" {
		return m.opts.Folder
	}
	return m.opts.Cwd
}

// startTurn sends message as a new turn and shows display in the transcript. When local tools are on, the turn
// declares them and extra.
func (m model) startTurn(display string, message chat.Message, readOnly bool, extra []chat.LocalToolDeclaration) (model, tea.Cmd) {
	message.ModelID = m.opts.ModelID
	declared := []string{}
	var runner ToolRunner
	for _, d := range m.opts.Local.Declarations {
		if (m.localOn && !readOnly) || localtools.ReadOnlyTool(d.Name) {
			message.LocalTools = append(message.LocalTools, d)
		}
	}
	if m.localOn {
		message.LocalTools = append(message.LocalTools, extra...)
		runner = m.opts.Local.Runner
	}
	for _, d := range message.LocalTools {
		declared = append(declared, d.Name)
	}
	message.LocalRepository = m.opts.LocalRepository
	message.ExtraSystemPrompt = chat.ExtraSystemPrompt(chat.PromptContext{
		Cwd:         m.opts.Cwd,
		Repo:        m.opts.Repo,
		OS:          m.opts.OS,
		Mode:        string(m.mode()),
		PersonaMode: string(m.personaMode),
		UserType:    m.opts.UserType,
		LeadTeamIDs: m.opts.LeadTeamIDs,
		LocalTools:  m.localOn,
		RepoSent:    message.LocalRepository != nil,
	})

	next, cmd := m.reduce(transcript.Sent{RequestID: message.RequestID, Text: display, Body: message.Text, Declared: declared, At: m.now()})
	nm := next.(model)
	nm.progress = ""
	session, ide, parent, room := nm.session, nm.opts.IDE, nm.baseCtx(), nm.messageRoom(message.Text)
	send := func() tea.Msg {
		if runner != nil {
			runner.BeginTurn(message.RequestID)
		}
		block, notice := editorContext(parent, ide, room)
		message.Text += block
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		return sendDoneMsg{body: message.Text, requestID: message.RequestID, chatID: session.ChatID(), err: session.SendMessage(ctx, message), notice: notice}
	}
	return nm, tea.Batch(cmd, send, nm.startTicking())
}

func (m *model) startTicking() tea.Cmd {
	if m.ticking {
		return nil
	}
	m.ticking = true
	return tea.Tick(spinnerInterval, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m model) cancelTurn(requestID string) tea.Cmd {
	session, parent := m.session, m.baseCtx()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, actionTimeout)
		defer cancel()
		if err := session.CancelTurn(ctx, requestID); err != nil {
			return actionDoneMsg{label: "Could not stop the reply", err: err}
		}
		return nil
	}
}

func (m model) postResult(e transcript.PostResult) tea.Cmd {
	api, chatID, parent := m.opts.API, m.chatID, m.baseCtx()
	if api == nil {
		return nil
	}
	return m.rt.track(func() tea.Msg {
		ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
		defer cancel()
		err := api.SubmitResult(ctx, chatID, e.CallID, e.Result)
		return resultPostedMsg{callID: e.CallID, ran: e.Ran, err: err}
	})
}

const maxParallelReadOnlyCalls = 16

func isParallelReadOnlyTool(name string) bool {
	switch name {
	case "read", "glob", "grep":
		return true
	default:
		return false
	}
}

// startNextCall runs queued local tool calls. Consecutive read-only calls (read, glob, grep) run
// concurrently in parallel; mutating calls (write, edit, shell, etc.) run strictly one at a time.
func (m model) startNextCall() (model, tea.Cmd) {
	for _, rc := range m.runningCalls {
		if !isParallelReadOnlyTool(rc.call.ToolName) {
			return m, nil
		}
	}
	var skipped []tea.Cmd
	var started []tea.Cmd
	for len(m.calls) > 0 && len(m.runningCalls) < maxParallelReadOnlyCalls {
		nextCall := m.calls[0]
		if len(m.runningCalls) > 0 && !isParallelReadOnlyTool(nextCall.ToolName) {
			break
		}
		m.calls = m.calls[1:]

		budget, err := chat.CallBudget(nextCall.Deadline, m.now().Add(m.session.ClockOffset()))
		if err != nil {
			next, cmd := m.reduce(transcript.NotStarted{Call: nextCall, Label: callLabel(nextCall), Reason: err})
			m = next.(model)
			skipped = append(skipped, cmd)
			continue
		}
		var cmd tea.Cmd
		m, cmd = m.runCall(nextCall, budget)
		started = append(started, cmd)
		if !isParallelReadOnlyTool(nextCall.ToolName) {
			break
		}
	}
	var all []tea.Cmd
	if len(skipped) > 0 {
		all = append(all, tea.Sequence(skipped...))
	}
	if len(started) > 0 {
		all = append(all, tea.Batch(started...))
	}
	if len(all) == 0 {
		return m, nil
	}
	if len(all) == 1 {
		return m, all[0]
	}
	return m, tea.Sequence(all...)
}

// runCall starts call with the time limit budget. A review tool call of the review turn goes to the review tools.
func (m model) runCall(call chat.LocalToolCallFrame, budget time.Duration) (model, tea.Cmd) {
	ctx, cancel := context.WithTimeout(m.baseCtx(), budget)
	rc := &runningCall{call: call, cancel: cancel}
	m.runningCalls = append(m.runningCalls, rc)
	m.syncRunningHead()
	m.stats.localCalls++

	if m.review != nil && m.review.requestID == call.RequestID && m.review.tools.Handles(call.ToolName) {
		tools := m.review.tools
		run := m.rt.track(func() tea.Msg {
			defer cancel()
			out := tools.Handle(ctx, call)
			return localDoneMsg{call: call, result: localtools.Result{Output: out.Output, Outcome: localtools.Outcome(out.Outcome), Summary: out.Summary, Ran: out.Ran}}
		})
		return m, tea.Batch(run, m.startTicking())
	}

	if !m.localOn {
		result := localtools.OffResult(m.offText())
		return m, func() tea.Msg {
			cancel()
			return localDoneMsg{call: call, result: result}
		}
	}

	runner, rt := m.opts.Local.Runner, m.rt
	ask := &asker{rt: rt, now: m.now, callID: call.CallID}
	run := rt.track(func() tea.Msg {
		defer cancel()
		result := runner.Handle(ctx, localtools.Call{ID: call.CallID, Name: call.ToolName, Input: call.Input}, ask,
			func(line string) { rt.post(progressMsg{callID: call.CallID, line: line}) })
		return localDoneMsg{call: call, result: result}
	})
	return m, tea.Batch(run, m.startTicking())
}

func (m model) localDone(msg localDoneMsg) (tea.Model, tea.Cmd) {
	if !slices.ContainsFunc(m.runningCalls, func(rc *runningCall) bool { return rc.call.CallID == msg.call.CallID }) {
		return m, nil
	}
	m.runningCalls = slices.DeleteFunc(m.runningCalls, func(rc *runningCall) bool {
		return rc.call.CallID == msg.call.CallID
	})
	m.syncRunningHead()
	preview := m.previews[msg.call.CallID]
	delete(m.previews, msg.call.CallID)

	label := preview.Label
	if label == "" {
		label = callLabel(msg.call)
	}
	next, cmd := m.reduce(transcript.LocalDone{
		Call:    msg.call,
		Ran:     msg.result.Ran,
		Outcome: string(msg.result.Outcome),
		Output:  msg.result.Output,
		Label:   label,
		Summary: msg.result.Summary,
		Detail:  callDetail(msg.call, preview, msg.result),
	})
	nm, startCmd := next.(model).startNextCall()
	notices := nm.hookNotices(msg.result.Notices)
	return nm, tea.Sequence(append(notices, tea.Batch(cmd, startCmd))...)
}

// runUserCommand runs a command that the user typed after "!". Esc, ctrl+c and exit stop it.
func (m model) runUserCommand(command string) (model, tea.Cmd) {
	if command == "" {
		return m, nil
	}
	if !m.localOn {
		m.setHint("Commands with ! need local tools, which are off: " + m.offText())
		return m, nil
	}
	if m.userRun != nil {
		m.setHint("A command is already running. Press esc to stop it, or ctrl+b to run it in the background.")
		return m, nil
	}

	ctx, cancel := context.WithTimeout(m.baseCtx(), userCommandTimeout)
	m.nextTaskID++
	id := m.nextTaskID
	m.userRun = &userRun{id: id, command: command, cancel: cancel}
	runner := m.opts.Local.Runner
	run := m.rt.track(func() tea.Msg {
		defer cancel()
		return userCommandMsg{id: id, command: command, result: runner.RunUserCommand(ctx, command)}
	})
	return m, run
}

func (m model) userCommandDone(msg userCommandMsg) (tea.Model, tea.Cmd) {
	if task := m.findTask(msg.id); task != nil {
		return m.backgroundDone(task, msg.result)
	}
	if m.userRun != nil && m.userRun.id == msg.id {
		m.userRun = nil
	}
	echo := m.render.Render(transcript.UserItem{Text: "! " + msg.command}, m.mainWidth())
	output := chat.SafeText(msg.result.Output)
	var detail []transcript.DetailLine
	for _, line := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		detail = append(detail, transcript.DetailLine{Text: line})
	}
	item := transcript.ToolItem{Name: "Bash(" + msg.command + ")", Summary: msg.result.Summary, Failed: msg.result.Outcome != localtools.OutcomeOK, Detail: detail}
	m.keep(transcript.UserItem{Text: "! " + msg.command})
	m.keep(item)

	kept := output
	if len(kept) > userOutputBytes {
		cut := len(kept) - userOutputBytes
		for cut < len(kept) && !utf8.RuneStart(kept[cut]) {
			cut++
		}
		kept = "…" + kept[cut:]
	}
	command := escapeLocalCommand(strings.ReplaceAll(msg.command, `"`, "'"))
	m.keepUserCommand("<local-command cmd=\"" + command + "\">\n" + escapeLocalCommand(kept) + "\n</local-command>")
	return m, m.println(echo + "\n" + m.render.Render(item, m.mainWidth()))
}

// keepUserCommand keeps block for the next prompt. It drops the oldest results over the limit.
func (m *model) keepUserCommand(block string) {
	m.userCommands = append(slices.Clone(m.userCommands), block)
	size := 0
	for i, kept := range slices.Backward(m.userCommands) {
		if size += len(kept); size > userResultsBytes && i < len(m.userCommands)-1 {
			m.userCommands = m.userCommands[i+1:]
			m.setHint("The next prompt sends only the newest command results.")
			return
		}
	}
}

// localCommandTag finds the start of a local-command or hook-context tag in any case, with spaces after the "<" or
// the "/".
var localCommandTag = regexp.MustCompile(`(?i)<(\s*/?\s*)(local-command|hook-context)`)

// escapeLocalCommand changes each "<" that starts a local-command or hook-context tag to "&lt;", so text inside the
// block cannot close it or open another one.
func escapeLocalCommand(s string) string {
	return localCommandTag.ReplaceAllString(s, "&lt;$1$2")
}

func (m model) mode() permissions.Mode {
	if m.opts.Local.Engine == nil {
		return permissions.ModeDefault
	}
	return m.opts.Local.Engine.Mode()
}

func (m *model) setHint(text string) {
	m.hint = chat.SafeLine(text)
	m.hintUntil = m.now().Add(4 * time.Second)
}

// addHistory adds text to the prompt history, and returns the command that saves it for the project.
func (m *model) addHistory(text string) tea.Cmd {
	if len(text) > history.MaxPromptBytes || output.RedactSignedURLs(text) != text || len(scanfile.Find(text)) != 0 {
		m.historyPos = len(m.history)
		return nil
	}
	if n := len(m.history); n == 0 || m.history[n-1] != text {
		m.history = append(m.history, text)
	}
	if len(m.history) > history.MaxPrompts {
		m.history = m.history[len(m.history)-history.MaxPrompts:]
	}
	m.historyPos = len(m.history)

	store, project := m.historyStore, m.memoryRoot()
	if store == nil {
		return nil
	}
	return m.rt.track(func() tea.Msg {
		if err := store.Add(project, text); err != nil {
			return historySavedMsg{err: err}
		}
		return nil
	})
}

func (m model) offText() string {
	if m.offReason != "" {
		return chat.SafeLine(m.offReason)
	}
	return "this folder is not trusted"
}

// shutdown stops the running turn and local work and closes the session. It runs after the program exits.
func (m model) shutdown() {
	m.stopVoice()
	m.stopFleetTick()
	for _, rc := range m.runningCalls {
		rc.cancel()
	}
	if m.running != nil {
		m.running.cancel()
	}
	if m.userRun != nil {
		m.userRun.cancel()
	}
	if m.assistant != nil {
		m.assistant.cancel()
	}
	for _, job := range m.agentJobs {
		job.cancel()
	}
	for _, task := range m.tasks {
		task.cancel()
	}
	m.closeIDE()
	closeSession(m.session, m.state.Turn)
}

func (m model) closeIDE() {
	if m.opts.IDE == nil {
		return
	}
	if err := m.opts.IDE.Close(); err != nil {
		m.log.Warn("editor connection not closed", logger.Err(err))
	}
}

// closeSession stops turn, unless an agent runs it, and closes session.
func closeSession(session ChatSession, turn *transcript.Turn) {
	if session == nil {
		return
	}
	if turn != nil && !isAgent(session) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = session.CancelTurn(ctx, turn.RequestID)
		cancel()
	}
	session.Close()
}

// newState returns the transcript state of a new chat on session.
func newState(session ChatSession) transcript.State {
	_, endsTurns := session.(TurnEnder)
	return transcript.State{ActionNames: map[string]string{}, Agent: isAgent(session), EndsTurns: endsTurns}
}

// agentBusy reports whether an agent's turn runs a tool, which can be quiet for longer than chat.StallLimit, or waits
// for an approval that the chat shows or holds.
func (m model) agentBusy() bool {
	if !m.state.Agent {
		return false
	}
	runsTool := m.state.Turn != nil && len(m.state.Turn.Tools) > 0
	return runsTool || m.serverPanel != nil || len(m.serverQueue) > 0 || len(m.deferred) > 0
}

// HookContextBlock returns the text that a prompt gets for the context that a UserPromptSubmit hook added.
func HookContextBlock(hookContext string) string {
	hookContext, _ = scanfile.Redact(hookContext)
	return "\n\n<hook-context>\n" + escapeLocalCommand(hookContext) + "\n</hook-context>"
}
