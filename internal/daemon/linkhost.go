package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/logger"
)

const ptySnapshotBytes = 32 << 10

// LinkHost is the daemon side of the agent link: it reports the daemon's
// sessions and runs the commands, answers, starts and streams that Nullify
// sends.
type LinkHost struct {
	s      *Server
	config func() (agentlink.Config, error)
	info   func() agentwire.HostInfo
}

// NewLinkHost returns the link host of s. config returns the owner's
// allowed roots on each use.
func NewLinkHost(s *Server, config func() (agentlink.Config, error)) *LinkHost {
	return &LinkHost{s: s, config: config, info: LocalHostInfo}
}

var _ agentlink.Local = (*LinkHost)(nil)

// HostInfo describes this machine and the backends it can run.
func (h *LinkHost) HostInfo() agentwire.HostInfo { return h.info() }

// LocalHostInfo describes this machine and the agent backends on its PATH.
func LocalHostInfo() agentwire.HostInfo {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	backends := []string{AgentNullify}
	for _, b := range []struct{ name, bin string }{{"claude-code", "claude"}, {"codex", "codex"}, {"cursor-agent", "cursor-agent"}, {"antigravity", "agy"}} {
		if _, err := exec.LookPath(b.bin); err == nil {
			backends = append(backends, b.name)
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
		acked := info.LinkAcked
		last := int64(sess.acp.Info().LastSeq)
		if !isActiveStatus(info.Status) && (info.RemoteID == "" || acked.Seq >= last) && len(info.OutboundCancels) == 0 {
			continue
		}
		requests := make([]agentwire.Request, 0, len(info.Requests))
		for _, r := range info.Requests {
			if !r.LinkAcked {
				requests = append(requests, r.Request)
			}
		}
		out = append(out, agentlink.Session{
			LocalID:  info.ID,
			RemoteID: info.RemoteID,
			Denied:   info.LinkDenied != "",
			Open:     openOf(info),
			Status:   linkStatus(info.Status),
			Acked:    acked,
			LastSeq:  last,
			Requests: requests,
			Cancels:  info.OutboundCancels,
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
		LocalID:     info.ID,
		Backend:     info.Agent,
		Mode:        mode,
		Cwd:         info.WorkDir,
		Title:       info.Title,
		Model:       info.Model,
		TokenSource: tokens,
		Origin:      origin,
	}
}

// Items returns up to max ACP events of a session after cursor.
func (h *LinkHost) Items(localID string, after agentwire.Cursor, max int) ([]agentlink.Item, error) {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return nil, err
	}
	if sess.acp == nil {
		return nil, nil
	}
	events, err := sess.acp.ReplayAfterSeq(uint64(max64(after.Seq, 0)))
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

// Opened records the Nullify id of a session.
func (h *LinkHost) Opened(localID, remoteID string) error {
	return h.update(localID, func(si *SessionInfo) { si.RemoteID = remoteID })
}

// Denied records that Nullify refused a session.
func (h *LinkHost) Denied(localID, reason, message string) error {
	return h.update(localID, func(si *SessionInfo) { si.LinkDenied = strings.TrimSpace(reason + ": " + message) })
}

// Acked records the committed cursor of a session when it moves forward.
func (h *LinkHost) Acked(localID string, c agentwire.Cursor) error {
	return h.update(localID, func(si *SessionInfo) {
		if c.Seq >= si.LinkAcked.Seq {
			si.LinkAcked = c
		}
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
// refuses messages from anyone but its controller.
func (h *LinkHost) Command(_ context.Context, localID string, cmd agentwire.Command) string {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return agentlink.AckNotFound
	}
	info := sess.journal.Info()
	switch cmd.Kind {
	case agentwire.CommandMessage:
		if info.Controller != "" && info.Controller != cmd.Actor.UserID {
			return agentlink.AckTakenOver
		}
		err = h.s.SendInput(localID, cmd.Text)
	case agentwire.CommandPause:
		err = h.s.PauseSession(localID)
	case agentwire.CommandResume:
		err = h.s.ResumeSession(localID)
	case agentwire.CommandCancel:
		err = h.s.StopSession(localID, false)
	case agentwire.CommandTakeover:
		err = h.setController(sess, cmd.Actor.UserID, "taken over by "+cmd.Actor.UserID)
	case agentwire.CommandRelease:
		err = h.setController(sess, "", "released to the agent")
	default:
		return agentlink.AckUnsupported
	}
	if err != nil {
		h.s.logf("command %s on %s: %v", cmd.Kind, localID, err)
		return agentlink.AckFailed
	}
	return ""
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
	return h.s.AnswerRequest(ctx, localID, a.RequestID, value, a.Via, a.By)
}

// Start starts a session that Nullify asked for. It runs only in a directory
// under the owner's allowed roots, which are none by default.
func (h *LinkHost) Start(_ context.Context, st agentwire.SessionStart) (string, string) {
	for _, info := range h.s.ListSessions() {
		if info.RemoteID == st.SessionID {
			return info.ID, ""
		}
	}
	cfg, err := h.config()
	if err != nil {
		h.s.logf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckFailed
	}
	if !agentlink.RootAllowed(cfg.AllowedRoots, st.Cwd) {
		return "", agentlink.AckRootRefused
	}
	id := "nl-" + strings.ToLower(st.SessionID)
	if !ValidSessionID(id) {
		id = ""
	}
	info, err := h.s.CreateSession(CreateSessionRequest{
		ID:         id,
		Agent:      st.Backend,
		WorkDir:    st.Cwd,
		Prompt:     st.Prompt,
		RemoteID:   st.SessionID,
		Title:      st.Title,
		Mode:       st.Mode,
		Model:      st.Model,
		OriginKind: st.Origin.Kind,
		OriginID:   st.Origin.ID,
		ViaGateway: st.TokenSource == agentwire.TokenSourceNullify && st.Backend != AgentNullify,
	})
	if err != nil {
		h.s.logf("session start %s: %v", st.SessionID, err)
		return "", agentlink.AckFailed
	}
	return info.ID, ""
}

// OpenPTY streams a session's terminal: the recent output first, then live
// output. Input reaches the terminal only from the user who took it over.
func (h *LinkHost) OpenPTY(_ context.Context, localID string, emit func([]byte)) (agentlink.StreamSource, error) {
	sess, err := h.s.lookupSession(localID)
	if err != nil {
		return nil, err
	}
	sess.mu.Lock()
	hasPTY := sess.ptyMaster != nil
	sess.mu.Unlock()
	if !hasPTY {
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

// Input writes viewer keystrokes when the viewer controls the session.
func (p *ptySource) Input(actor agentwire.Actor, data []byte) error {
	info, err := p.h.s.GetSession(p.id)
	if err != nil {
		return err
	}
	if info.Controller == "" || info.Controller != actor.UserID {
		return fmt.Errorf("%w: take over session %s before typing in its terminal", ErrInvalidAction, p.id)
	}
	return p.h.s.WriteTerminal(p.id, data)
}

// Resize sets the terminal size.
func (p *ptySource) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 || cols > 1000 || rows > 1000 {
		return fmt.Errorf("%w: terminal size %dx%d", ErrInvalidAction, cols, rows)
	}
	return p.h.s.ResizeSession(p.id, uint16(cols), uint16(rows))
}

// Close stops the output copy.
func (p *ptySource) Close() { p.untap() }
