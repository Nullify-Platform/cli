package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/procports"
	"github.com/nullify-platform/cli/internal/workfiles"
)

const ptySnapshotBytes = 32 << 10

// AgentBackends are the agent backends that Nullify may start or message.
// A shell, the gateway chat and a custom command are not among them.
var AgentBackends = []string{AgentNullify, "claude-code", "codex", "cursor-agent", "antigravity", "devin"}

// LinkHost is the daemon side of the agent link of one enrolled instance: it
// reports the sessions of that instance and runs the commands, answers,
// starts and streams that it sends.
type LinkHost struct {
	capacity subscriptionCache
	s        *Server
	store    agentlink.Store
	config   func() (agentlink.Config, error)
	info     func() agentwire.HostInfo
	// instance is the enrolled instance of the link.
	instance string
	// defaultInstance returns the instance that gets the sessions the user
	// started on this machine.
	defaultInstance func() string
	// workspace lets people open shells and files in the working directory of
	// a session. Only the host of a sandbox sets it.
	workspace bool
}

// NewLinkHost returns the link host of s for the agent link of instance.
// The store supplies current settings on each launch. defaultInstance
// returns the instance that the user chose for local sessions.
func NewLinkHost(s *Server, store agentlink.Store, instance string, defaultInstance func() string) *LinkHost {
	return &LinkHost{s: s, store: store, config: store.LoadConfig, info: LocalHostInfo, instance: instance, defaultInstance: defaultInstance}
}

// belongs reports whether a session is for this link: an agent session
// that this instance started or opened, or a local agent session with no
// instance when this is the default instance. Shell, gateway and custom
// sessions stay local: no link reports, commands or streams them.
func (h *LinkHost) belongs(info SessionInfo) bool {
	if !remoteAgent(info) {
		return false
	}
	if info.LinkInstance != "" {
		return info.LinkInstance == h.instance
	}
	return h.instance == h.defaultInstance()
}

// own returns a session of this link, or ErrSessionNotFound for a session
// of another instance.
func (h *LinkHost) own(localID string) (*managedSession, error) {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return nil, err
	}
	if !h.belongs(sess.journal.Info()) {
		return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, localID)
	}
	return sess, nil
}

// remoteAgent reports whether Nullify may message a session: it runs an
// agent backend, not a shell or a command the user named.
func remoteAgent(info SessionInfo) bool {
	return !info.Custom && slices.Contains(AgentBackends, info.Agent)
}

var _ agentlink.Local = (*LinkHost)(nil)

// HostInfo describes this machine and the backends it can run.
func (h *LinkHost) HostInfo() agentwire.HostInfo {
	info := h.info()
	if h.config != nil {
		if cfg, err := h.config(); err == nil {
			info.AllowedRoots = slices.Clone(cfg.AllowedRoots)
		}
	}
	info.RequiresApprovals = h.s.RequiresApprovals()
	return info
}

// LocalHostInfo describes this machine and the agent backends on its PATH.
func LocalHostInfo() agentwire.HostInfo {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	backends := []string{AgentNullify}
	for _, b := range []struct {
		name string
		bins []string
	}{
		{"claude-code", []string{"claude"}},
		{"codex", []string{"codex"}},
		{"cursor-agent", []string{"cursor-agent"}},
		{"antigravity", []string{"antigravity", "agy"}},
		{"devin", []string{"devin"}},
	} {
		for _, bin := range b.bins {
			if _, err := exec.LookPath(bin); err == nil {
				backends = append(backends, b.name)
				break
			}
		}
	}
	return agentwire.HostInfo{
		Hostname:   hostname,
		Platform:   runtime.GOOS + "/" + runtime.GOARCH,
		CLIVersion: logger.Version,
		Backends:   backends,
	}
}

// Sessions returns the sessions the link reports: every live session, and
// every session Nullify knows that still has unsent events.
func (h *LinkHost) Sessions() []agentlink.Session {
	h.s.mu.RLock()
	all := make([]*managedSession, 0, len(h.s.sessions))
	for _, sess := range h.s.sessions {
		all = append(all, sess)
	}
	h.s.mu.RUnlock()

	out := make([]agentlink.Session, 0, len(all))
	for _, sess := range all {
		if sess.acp == nil {
			continue
		}
		info := sess.journal.Info()
		if !h.belongs(info) {
			continue
		}
		acked := info.LinkAcked
		last := int64(sess.acp.Info().LastSeq)
		st := linkStatus(info.Status)
		terminalPending := info.RemoteID != "" && agentwire.IsTerminalStatus(st) && info.LinkTerminalSent != st
		if !isActiveStatus(info.Status) && (info.RemoteID == "" || (acked.Seq >= last && !terminalPending)) && len(info.OutboundCancels) == 0 {
			continue
		}
		requests := make([]agentwire.Request, 0, len(info.Requests))
		for _, r := range info.Requests {
			if !r.LinkAcked {
				requests = append(requests, r.Request)
			}
		}
		owner := h.shellOwner(info)
		out = append(out, agentlink.Session{
			LocalID:         info.ID,
			SkipPermissions: info.SkipPermissions,
			RemoteID:        info.RemoteID,
			Denied:          info.LinkDenied != "",
			Open:            openOf(info),
			Status:          linkStatus(info.Status),
			Acked:           acked,
			LastSeq:         last,
			Requests:        requests,
			AwaitsMessage:   info.AwaitsMessage,
			Cancels:         info.OutboundCancels,
			Pausable:        sess.pausable(),
			Terminal:        sess.hasTerminal(),
			Processes:       procports.Supported(),
			Browser:         h.s.sessionBrowser(info.ID) != nil,
			Model:           sess.takesModel(),
			Workspace:       h.workspace && shellsSupported,
			ShellOwner:      owner,
			MachineShell:    !h.workspace && shellsSupported && owner != "",
		})
	}
	slices.SortFunc(out, func(a, b agentlink.Session) int { return strings.Compare(a.LocalID, b.LocalID) })
	return out
}

func openOf(info SessionInfo) agentwire.SessionOpen {
	mode := info.Mode
	if mode == "" {
		mode = "coding"
	}
	origin := agentwire.Origin{Kind: info.OriginKind, ID: info.OriginID}
	if origin.Kind == "" {
		origin = agentwire.Origin{Kind: "cli", ID: info.ID}
	}
	tokens := info.TokenSource
	if tokens == "" {
		tokens = agentwire.TokenSourceCustomer
	}
	return agentwire.SessionOpen{
		SkipPermissions: &info.SkipPermissions,
		LocalID:         info.ID,
		Backend:         info.Agent,
		Mode:            mode,
		Cwd:             info.WorkDir,
		Title:           info.Title,
		Model:           info.Model,
		TokenSource:     tokens,
		Origin:          origin,
	}
}

// Items returns up to max ACP events of a session after cursor. When after
// names an epoch, Replay handles epoch rollbacks safely.
func (h *LinkHost) Items(localID string, after agentwire.Cursor, max int) ([]agentlink.Item, error) {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return nil, err
	}
	if sess.acp == nil {
		return nil, nil
	}
	var events []JournalEvent
	if after.Epoch != "" {
		_, events, err = sess.acp.Replay(Cursor{Epoch: after.Epoch, Seq: uint64(max64(after.Seq, 0))})
	} else {
		events, err = sess.acp.ReplayAfterSeq(uint64(max64(after.Seq, 0)))
	}
	if err != nil {
		return nil, err
	}
	out := make([]agentlink.Item, 0, min(len(events), max))
	for _, ev := range events {
		if len(out) == max {
			break
		}
		out = append(out, agentlink.Item{Epoch: ev.Epoch, EventItem: agentwire.EventItem{Seq: int64(ev.Seq), TS: ev.Timestamp, Type: ev.Kind, Payload: ev.Payload}})
	}
	return out, nil
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (h *LinkHost) update(localID string, fn func(*SessionInfo)) error {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return err
	}
	return sess.journal.UpdateInfo(fn)
}

// Opened records the Nullify id of a session and that it belongs to the
// instance of this link.
func (h *LinkHost) Opened(localID, remoteID string) error {
	return h.update(localID, func(si *SessionInfo) {
		if h.belongs(*si) {
			si.RemoteID, si.LinkInstance = remoteID, h.instance
		}
	})
}

// Denied records that Nullify refused a session.
func (h *LinkHost) Denied(localID, reason, message string) error {
	return h.update(localID, func(si *SessionInfo) { si.LinkDenied = strings.TrimSpace(reason + ": " + message) })
}

// Acked records the committed cursor of a session, allowing rollback when
// hello.ok resets the cursor to an earlier sequence or epoch.
func (h *LinkHost) Acked(localID string, c agentwire.Cursor) error {
	return h.update(localID, func(si *SessionInfo) {
		si.LinkAcked = c
	})
}

// TerminalReported records that a terminal status was sent to Nullify.
func (h *LinkHost) TerminalReported(localID, status string) error {
	return h.update(localID, func(si *SessionInfo) {
		si.LinkTerminalSent = status
	})
}

// RequestAcked marks a request that Nullify stored, so the link does not
// send it again.
func (h *LinkHost) RequestAcked(localID, requestID string) error {
	return h.update(localID, func(si *SessionInfo) {
		for i := range si.Requests {
			if si.Requests[i].RequestID == requestID {
				si.Requests[i].LinkAcked = true
			}
		}
	})
}

// CancelSent removes a sent request cancel.
func (h *LinkHost) CancelSent(localID, requestID string) error {
	return h.update(localID, func(si *SessionInfo) {
		si.OutboundCancels = slices.DeleteFunc(si.OutboundCancels, func(c agentwire.RequestCancel) bool { return c.RequestID == requestID })
	})
}

// Command runs a command that the link authorized. A taken-over session
// refuses a message or a release from anyone but its controller. It returns the
// error code of the ack, or "", and a reason that a person can read.
func (h *LinkHost) Command(_ context.Context, localID string, cmd agentwire.Command) (code, reason string) {
	sess, err := h.own(localID)
	if err != nil {
		return agentlink.AckNotFound, ""
	}
	info := sess.journal.Info()
	switch cmd.Kind {
	case agentwire.CommandMessage:
		if info.Controller != "" && info.Controller != cmd.Actor.UserID {
			return agentlink.AckTakenOver, ""
		}
		err = h.s.sendMessage(localID, cmd.Text, cmd.Model)
	case agentwire.CommandPause:
		err = h.s.PauseSession(localID)
	case agentwire.CommandResume:
		err = h.s.ResumeSession(localID)
	case agentwire.CommandCancel:
		err = h.s.StopSession(localID, false)
	case agentwire.CommandTakeover:
		err = h.setController(sess, cmd.Actor.UserID, "taken over by "+cmd.Actor.UserID)
	case agentwire.CommandRelease:
		if info.Controller != "" && info.Controller != cmd.Actor.UserID {
			return agentlink.AckTakenOver, ""
		}
		err = h.setController(sess, "", "released to the agent")
	default:
		return agentlink.AckUnsupported, ""
	}
	var refused ModelRefused
	switch {
	case errors.As(err, &refused):
		return agentlink.AckUnsupported, refused.Error()
	case err != nil:
		h.s.logf("command %s on %s: %v", cmd.Kind, localID, err)
		return agentlink.AckFailed, ""
	}
	return "", ""
}

func (h *LinkHost) setController(sess *managedSession, userID, note string) error {
	if err := sess.journal.UpdateInfo(func(si *SessionInfo) { si.Controller = userID }); err != nil {
		return err
	}
	_, err := sess.appendAndBroadcast(JournalEvent{Kind: EventKindStatus, Status: sess.journal.Info().Status, Data: note})
	return err
}

// Answer gives a remote answer to the backend of a session.
func (h *LinkHost) Answer(ctx context.Context, localID string, a agentwire.Answer) error {
	value, err := agentlink.ParseAnswer(a.Answer)
	if err != nil {
		return err
	}
	if _, err := h.own(localID); err != nil {
		return err
	}
	if strings.HasPrefix(a.RequestID, claudeConsentID) && !h.ownsMachine(a.By) {
		return errNotMachineOwner
	}
	return h.s.AnswerRequest(ctx, localID, a.RequestID, value, a.Via, a.By)
}

var errNotMachineOwner = fmt.Errorf("%w: only the person who linked this machine lets Claude Code run without approvals; a person at the machine answers with `nullify session attach`", ErrInvalidAction)

// ownsMachine reports whether a person linked this machine to Nullify. It is
// false for everybody when the enrolment cannot be read.
func (h *LinkHost) ownsMachine(userID string) bool {
	return userID != "" && userID == machineOwner(h.store, h.instance)
}

// Start starts a session that Nullify asked for. It runs only in a directory
// under the owner's allowed roots, which are none by default.
func (h *LinkHost) Start(_ context.Context, st agentwire.SessionStart) (string, string) {
	for _, info := range h.s.ListSessions() {
		if info.RemoteID == st.SessionID && info.LinkInstance == h.instance {
			return info.ID, ""
		}
	}
	if !slices.Contains(AgentBackends, st.Backend) || !slices.Contains(h.HostInfo().Backends, st.Backend) {
		h.s.logf("session start %s: refuse backend %q", st.SessionID, st.Backend)
		return "", agentlink.AckUnsupported
	}
	cfg, err := h.config()
	if err != nil {
		h.s.logf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckFailed
	}
	scope := agentlink.AllowedRoot(cfg.AllowedRoots, st.Cwd)
	if scope == "" {
		return "", agentlink.AckRootRefused
	}
	profiles, err := h.subscriptionPool(cfg, st)
	if err != nil {
		h.s.logf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckFailed
	}
	id := "nl-" + strings.ToLower(st.SessionID)
	if !ValidSessionID(id) {
		id = ""
	}
	info, err := h.s.CreateSession(CreateSessionRequest{
		ID:               id,
		Agent:            st.Backend,
		SkipPermissions:  st.SkipPermissions,
		shellOwner:       st.Actor.UserID,
		subscriptionPool: profiles,
		WorkDir:          st.Cwd,
		Prompt:           st.Prompt,
		RemoteID:         st.SessionID,
		LinkInstance:     h.instance,
		Title:            st.Title,
		Mode:             st.Mode,
		Model:            st.Model,
		OriginKind:       st.Origin.Kind,
		OriginID:         st.Origin.ID,
		ToolScope:        scope,
		ViaGateway:       st.TokenSource == agentwire.TokenSourceNullify && st.Backend != AgentNullify,
	})
	switch {
	case errors.Is(err, ErrLoginExpired):
		h.s.errorf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckLoginExpired
	case errors.Is(err, ErrResourceSaturated):
		h.s.errorf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckResourceSaturated
	case err != nil:
		h.s.logf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckFailed
	}
	return info.ID, ""
}

func (h *LinkHost) subscriptionPool(cfg agentlink.Config, st agentwire.SessionStart) ([]string, error) {
	if h.s.guest != nil || st.TokenSource != agentwire.TokenSourceCustomer || (st.Backend != "codex" && st.Backend != "claude-code") {
		if st.SubscriptionProfile != "" {
			return nil, errors.New("unsupported subscription target")
		}
		return nil, nil
	}
	selection, err := h.store.SubscriptionSelection(cfg, h.instance, st.Backend)
	if err != nil {
		return nil, err
	}
	chosen := st.SubscriptionProfile
	if chosen != "" && (cfg.SubscriptionUsageCLI == "" || len(selection.Profiles) == 0) {
		return nil, errors.New("subscription capacity is unavailable")
	}
	if chosen == "" {
		if selection.Stale {
			return nil, errors.New("pinned subscription is no longer in the pool; select another profile or return to automatic selection")
		}
		chosen = selection.Selected
	}
	names := selection.Profiles
	if chosen != "" && st.SubscriptionProfile != "auto" {
		if !slices.Contains(names, chosen) {
			return nil, errors.New("subscription is not configured")
		}
		names = []string{chosen}
	}
	if len(names) == 0 || cfg.SubscriptionUsageCLI == "" {
		return names, nil
	}
	return h.availableProfiles(st.Backend, names)
}

// SessionPorts returns the loopback ports that the process tree of a
// session listens on. A session with no live process of its own has none.
// The pid is read again after the walk, so a pid that the system gave to
// another process after the session ended is not used.
func (h *LinkHost) SessionPorts(localID string) ([]int, error) {
	sess, err := h.own(localID)
	if err != nil {
		return nil, err
	}
	pid := livePID(sess)
	ports, err := procports.Loopback(pid)
	if err != nil {
		return nil, err
	}
	if livePID(sess) != pid {
		ports = nil
	}
	sess.mu.Lock()
	opened := sess.shells
	sess.mu.Unlock()
	if opened == nil {
		return ports, nil
	}
	fromShells, err := procports.Loopback(opened.PID())
	return append(ports, fromShells...), err
}

// ErrNoWorkspace means that this host lets no one open a shell or the files
// of a session: only a sandbox does.
var ErrNoWorkspace = errors.New("the host does not share this workspace")

// openWorkspace returns a live session whose working directory people may
// use.
func (h *LinkHost) openWorkspace(localID string) (*managedSession, error) {
	if !h.workspace {
		return nil, ErrNoWorkspace
	}
	sess, err := h.own(localID)
	if err != nil {
		return nil, err
	}
	if !isActiveStatus(sess.journal.Info().Status) {
		return nil, fmt.Errorf("%w: session %s has ended", ErrInvalidAction, localID)
	}
	return sess, nil
}

// OpenShell opens shell n of a person in the working directory of a session.
// The shells of a session stop with it.
func (h *LinkHost) OpenShell(_ context.Context, localID, userID, n string, emit func([]byte), ended func()) (agentlink.StreamSource, error) {
	sess, err := h.own(localID)
	if err != nil {
		return nil, err
	}
	info := sess.journal.Info()
	if !h.workspace && (userID == "" || userID != h.shellOwner(info)) {
		return nil, ErrNoWorkspace
	}
	if !isActiveStatus(info.Status) {
		return nil, ErrInvalidAction
	}
	sess.mu.Lock()
	if sess.shells == nil {
		opened := newShells(h.s.self, sess.journal.Info().WorkDir, buildSessionEnv(os.Environ(), map[string]string{"TERM": "xterm-256color"}))
		sess.shells = opened
		go func() {
			<-sess.done
			opened.Close()
		}()
	}
	opened := sess.shells
	sess.mu.Unlock()
	return opened.Open(shellKey{userID: userID, n: n}, emit, ended)
}

// shellOwner returns the person who may open shells in a session of a machine:
// the one who started it from Nullify, or the owner of the laptop for a session
// that started on it.
func (h *LinkHost) shellOwner(info SessionInfo) string {
	if info.ShellOwner != "" {
		return info.ShellOwner
	}
	e, err := h.store.Load(h.instance)
	if err != nil || e.Kind != agentlink.KindLaptop {
		return ""
	}
	return e.OwnerUserID
}

// Shells returns the running shells of a person in a session.
func (h *LinkHost) Shells(localID, userID string) []agentwire.ShellTab {
	if opened := h.openedShells(localID); opened != nil {
		return opened.List(userID)
	}
	return nil
}

// EndShell ends shell n of a person and all that it started.
func (h *LinkHost) EndShell(localID, userID, n string) error {
	if _, err := h.own(localID); err != nil {
		return err
	}
	if opened := h.openedShells(localID); opened != nil {
		opened.End(shellKey{userID: userID, n: n})
	}
	return nil
}

func (h *LinkHost) openedShells(localID string) *shells {
	sess, err := h.own(localID)
	if err != nil {
		return nil
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.shells
}

// OpenFiles serves the files of the working directory of a session until the
// session ends.
func (h *LinkHost) OpenFiles(ctx context.Context, localID string, emit func(to string, p []byte), ended func()) (agentlink.StreamSource, error) {
	sess, err := h.openWorkspace(localID)
	if err != nil {
		return nil, err
	}
	files, err := workfiles.Open(ctx, sess.journal.Info().WorkDir, emit)
	if err != nil {
		return nil, err
	}
	go func() {
		select {
		case <-sess.done:
			files.Close()
			ended()
		case <-ctx.Done():
		}
	}()
	return files, nil
}

func (s *managedSession) pausable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return pauseSupported && s.pid > 0
}

// takesModel reports whether a message can change the model of the agent.
func (s *managedSession) takesModel() bool { return s.drv != nil }

func (s *managedSession) hasTerminal() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ptyMaster != nil
}

// livePID returns the pid of the running process of a session, or 0.
func livePID(sess *managedSession) int {
	sess.mu.Lock()
	pid, drv := sess.pid, sess.drv
	sess.mu.Unlock()
	if drv != nil {
		return drv.PID()
	}
	return pid
}

// OpenPTY streams a session's terminal: the recent output first, then live
// output. Input reaches the terminal only from the user who took it over.
func (h *LinkHost) OpenPTY(_ context.Context, localID string, emit func([]byte)) (agentlink.StreamSource, error) {
	sess, err := h.own(localID)
	if err != nil {
		return nil, err
	}
	if !sess.hasTerminal() {
		return nil, fmt.Errorf("%w: session %s has no terminal", ErrInvalidAction, localID)
	}
	emit(h.snapshot(sess))
	untap, err := h.s.AddOutputTap(localID, emit)
	if err != nil {
		return nil, err
	}
	return &ptySource{h: h, id: localID, untap: untap}, nil
}

func (h *LinkHost) snapshot(sess *managedSession) []byte {
	last := sess.journal.Info().LastSeq
	events, err := sess.journal.ReplayAfterSeq(last - min(last, 512))
	if err != nil {
		return nil
	}
	var out []byte
	for _, ev := range events {
		if ev.Kind == EventKindStdout {
			out = append(out, ev.Data...)
		}
	}
	if len(out) > ptySnapshotBytes {
		out = out[len(out)-ptySnapshotBytes:]
	}
	return out
}

type ptySource struct {
	h     *LinkHost
	id    string
	untap func()
}

// Input writes viewer keystrokes when the viewer controls the session. While
// Claude Code can ask for the consent to run with no approvals, only the person
// who linked the machine types.
func (p *ptySource) Input(actor agentwire.Actor, data []byte) error {
	info, err := p.h.s.GetSession(p.id)
	if err != nil {
		return err
	}
	if info.Controller == "" || info.Controller != actor.UserID {
		return fmt.Errorf("%w: take over session %s before typing in its terminal", ErrInvalidAction, p.id)
	}
	if !p.h.workspace && !p.h.ownsMachine(actor.UserID) && p.h.s.asksConsent(info) {
		return errNotMachineOwner
	}
	return p.h.s.typeKeys(p.id, data)
}

// Resize sets the terminal size.
func (p *ptySource) Resize(cols, rows int) error {
	if err := checkTerminalSize(cols, rows); err != nil {
		return err
	}
	return p.h.s.ResizeSession(p.id, uint16(cols), uint16(rows))
}

func checkTerminalSize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000 {
		return fmt.Errorf("%w: terminal size %dx%d", ErrInvalidAction, cols, rows)
	}
	return nil
}

// Close stops the output copy.
func (p *ptySource) Close() { p.untap() }
