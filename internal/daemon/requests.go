package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
)

// raiseRequest opens a request: the session waits, `nullify session attach`
// shows it and the agent link sends it to Nullify.
func (s *Server) raiseRequest(sess *managedSession, req agentwire.Request, answer Answerer) {
	id := sess.journal.Info().ID
	req, stops := withStopOption(req)
	if stops {
		answer = s.orStop(id, req.Options[0], answer)
	}
	if err := req.Validate(); err != nil {
		s.errorf("the agent of session %s waits for an answer that Nullify cannot ask for: %v", id, err)
		s.noteSession(id, "The agent waits for an answer that Nullify cannot ask for ("+err.Error()+"). Answer it in the terminal of the session, or stop the session.")
		return
	}
	req = redactRequest(req)

	sess.mu.Lock()
	if sess.answerers == nil {
		sess.answerers = make(map[string]Answerer)
	}
	_, exists := sess.answerers[req.RequestID]
	sess.answerers[req.RequestID] = answer
	sess.mu.Unlock()
	if exists {
		return
	}

	now := time.Now().UTC()
	if err := sess.journal.UpdateInfo(func(si *SessionInfo) {
		si.Requests = append(si.Requests, PendingRequest{Request: req, CreatedAt: now})
		if si.Status == StatusRunning {
			si.Status = StatusWaitingApproval
		}
		if si.PendingApproval == nil {
			si.PendingApproval = &PendingApproval{ID: req.RequestID, Summary: requestSummary(req), CreatedAt: now}
		}
	}); err != nil {
		s.logf("save request: %v", err)
	}
	if _, err := sess.appendAndBroadcast(JournalEvent{
		Kind:       EventKindApprovalRequest,
		ApprovalID: req.RequestID,
		Data:       requestSummary(req),
		Status:     StatusWaitingApproval,
	}); err != nil {
		s.logf("journal request: %v", err)
	}
	s.changed(sess)
}

// optionStop is the answer that stops the session.
const optionStop = "stop_session"

// withStopOption adds an answer that stops the session to a request with one
// answer alone, because a person needs a choice. It reports whether it did.
func withStopOption(req agentwire.Request) (agentwire.Request, bool) {
	if len(req.Options) != 1 {
		return req, false
	}
	req.Options = append(slices.Clone(req.Options), agentwire.RequestOption{ID: optionStop, Label: "Stop the session", Kind: agentwire.OptionRejectOnce})
	return req, true
}

// orStop returns an answerer that stops session id for optionStop, after it gave
// the agent the only answer of its own when that answer refuses.
func (s *Server) orStop(id string, only agentwire.RequestOption, answer Answerer) Answerer {
	return func(ctx context.Context, value agentlink.AnswerValue) error {
		if value.OptionID != optionStop {
			return answer(ctx, value)
		}
		if only.Kind == agentwire.OptionRejectOnce || only.Kind == agentwire.OptionRejectAlways {
			if err := answer(ctx, agentlink.AnswerValue{OptionID: only.ID}); err != nil {
				s.logf("refuse a request of %s before its session stops: %v", id, err)
			}
		}
		go func() {
			if err := s.StopSession(id, false); err != nil {
				s.errorf("stop session %s: %v", id, err)
			}
		}()
		return nil
	}
}

// AnswerRequest gives the first answer to an open request to the backend and
// closes the request. It claims the request before it delivers the answer,
// so of answers that arrive at once only the first reaches the backend; a
// delivery that fails opens the request again. An answer with an option
// that the request does not offer is refused, from the terminal as from a
// remote client. via names the client: agentwire.ViaHost for the terminal,
// or the client of a remote answer.
func (s *Server) AnswerRequest(ctx context.Context, id, requestID string, value agentlink.AnswerValue, via, by string) error {
	sess, err := s.lookupSession(id)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	answer := sess.answerers[requestID]
	switch {
	case answer == nil:
		sess.mu.Unlock()
		return fmt.Errorf("%w: session %s has no open request %q", ErrInvalidAction, id, requestID)
	case !offered(sess.journal.Info().Requests, requestID, value.OptionID):
		sess.mu.Unlock()
		return fmt.Errorf("%w: request %q does not offer %q", ErrInvalidAction, requestID, value.OptionID)
	}
	delete(sess.answerers, requestID)
	sess.mu.Unlock()
	if err := answer(ctx, value); err != nil {
		sess.mu.Lock()
		if _, again := sess.answerers[requestID]; !again {
			sess.answerers[requestID] = answer
		}
		sess.mu.Unlock()
		return fmt.Errorf("deliver answer to %s: %w", requestID, err)
	}
	s.closeRequest(sess, requestID, value, via, by)
	return nil
}

// offered reports whether the open request requestID offers option. An
// answer without an option is not checked here, and the backend checks it.
// A request that is not open, or that shows no options, takes only an
// answer that refuses.
func offered(open []PendingRequest, requestID, option string) bool {
	for _, r := range open {
		switch {
		case r.RequestID != requestID:
			continue
		case option == "":
			return true
		case len(r.Options) == 0:
			return option == agentlink.OptionRejectOnce || option == agentlink.OptionRejectAlways
		}
		return slices.ContainsFunc(r.Options, func(o agentwire.RequestOption) bool { return o.ID == option })
	}
	return option == agentlink.OptionRejectOnce || option == agentlink.OptionRejectAlways
}

// closeRequest removes an open request. A local answer or a withdrawn
// request also queues a request.cancel for Nullify.
func (s *Server) closeRequest(sess *managedSession, requestID string, value agentlink.AnswerValue, via, by string) {
	sess.mu.Lock()
	delete(sess.answerers, requestID)
	sess.mu.Unlock()

	found := false
	cancel := cancelFor(requestID, value, via)
	if err := sess.journal.UpdateInfo(func(si *SessionInfo) {
		before := len(si.Requests)
		si.Requests = slices.DeleteFunc(si.Requests, func(r PendingRequest) bool { return r.RequestID == requestID })
		found = len(si.Requests) != before
		if !found {
			return
		}
		si.PendingApproval = nil
		if len(si.Requests) > 0 {
			next := si.Requests[0]
			si.PendingApproval = &PendingApproval{ID: next.RequestID, Summary: requestSummary(next.Request), CreatedAt: next.CreatedAt}
		} else if si.Status == StatusWaitingApproval {
			si.Status = StatusRunning
		}
		if cancel != nil {
			si.OutboundCancels = append(si.OutboundCancels, *cancel)
		}
	}); err != nil {
		s.logf("save request answer: %v", err)
	}
	if !found {
		return
	}

	if _, err := sess.appendAndBroadcast(JournalEvent{
		Kind:       EventKindApprovalResponse,
		ApprovalID: requestID,
		Decision:   decisionOf(value, via),
		Reason:     strings.TrimSpace(via + " " + by),
		Status:     sess.journal.Info().Status,
	}); err != nil {
		s.logf("journal request answer: %v", err)
	}
	s.changed(sess)
}

func cancelFor(requestID string, value agentlink.AnswerValue, via string) *agentwire.RequestCancel {
	switch via {
	case "":
		return &agentwire.RequestCancel{RequestID: requestID, Reason: agentwire.CancelNotNeeded}
	case agentwire.ViaHost:
		return &agentwire.RequestCancel{RequestID: requestID, Reason: agentwire.CancelAnsweredLocally, Via: agentwire.ViaHost, Answer: value.RawAnswer()}
	default:
		return nil
	}
}

func decisionOf(value agentlink.AnswerValue, via string) string {
	switch {
	case via == "":
		return "withdrawn"
	case strings.HasPrefix(value.OptionID, "allow"):
		return "approved"
	case strings.HasPrefix(value.OptionID, "reject"):
		return "denied"
	default:
		return "answered"
	}
}

// recordACP journals one ACP item and wakes the agent link.
func (s *Server) recordACP(sess *managedSession, kind string, payload json.RawMessage) {
	if sess.acp == nil {
		return
	}
	if _, err := sess.acp.Append(JournalEvent{Kind: kind, Payload: payload}); err != nil {
		s.logf("journal %s: %v", kind, err)
		return
	}
	s.changed(sess)
}

// recordStatus journals a status item for the agent link.
func (s *Server) recordStatus(sess *managedSession, status, reason string) {
	s.recordACP(sess, acpKindStatus, mustJSON(agentwire.SessionStatus{Status: linkStatus(status), Reason: reason}))
}

// linkStatus maps a daemon status to a session status of the contract.
// Waiting is derived from open requests, so it reports running.
func linkStatus(status string) string {
	switch status {
	case StatusWaitingApproval:
		return agentwire.StatusRunning
	default:
		return status
	}
}

func (s *Server) changed(sess *managedSession) {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn(sess.journal.Info().ID)
	}
}

// SetChangeObserver sets the function that the daemon calls after a session
// changes. The agent link uses it to send without polling.
func (s *Server) SetChangeObserver(fn func(sessionID string)) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

// errorf logs a problem that the owner of this machine must fix.
func (s *Server) errorf(format string, args ...any) {
	s.logf("ERROR "+format, args...)
}

func (s *Server) logf(format string, args ...any) {
	if s.logger != nil {
		s.logger(fmt.Sprintf(format, args...))
	}
}
