// Package transcript turns chat frames and local events into transcript items and side effects. Reduce is pure, so
// table tests cover every rule; the terminal UI only carries out the effects.
package transcript

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
)

// State is the transcript state of one chat.
type State struct {
	// Turn is the turn that this process sent and that has not ended, or nil.
	Turn *Turn
	// ReplyComplete reports whether the latest turn ended with a successful reply.
	ReplyComplete bool
	// Title is the chat title.
	Title string
	// Pending are the server approvals of the running turn. They open when the turn ends, or at once when Agent
	// is set.
	Pending []chat.PendingActionFrame
	// Agent is set for the turns of an agent that runs its own tools: each server approval opens when it comes,
	// because the turn waits for it, and a turn has no TurnLimit, because an agent can work for longer.
	Agent bool
	// EndsTurns is set when the session ends each turn itself, so a turn has no TurnLimit here.
	EndsTurns bool
	// ActionNames maps server action ids to their display names.
	ActionNames map[string]string
	// ActionResults maps server action ids to the status of the result last shown. Nullify may send the same result
	// more than once, and it is shown once.
	ActionResults map[string]string
}

// Turn is the live state of a running turn.
type Turn struct {
	RequestID string
	// Body is the message text as sent, to find the turn in the chat history.
	Body    string
	Started time.Time
	// LastFrame is when the chat connection last delivered a frame, or when local work last kept the turn busy.
	LastFrame     time.Time
	Guard         *chat.CallGuard
	Stream        string
	StreamVersion uint64
	Status        string
	Subtasks      []Subtask
	Tools         []RunningTool
	Cards         []chat.AnswerCard
	Results       []chat.ResultCard
	Cancelling    bool
	// CancelAt is when the user asked to stop the turn.
	CancelAt time.Time
	// Heard is set when a frame of the turn came.
	Heard bool
	// Probed is set when the chat history was read for the turn since its last frame.
	Probed bool
}

// Activity returns what the spinner shows for the turn: the latest status from Nullify, or a neutral word.
func (t *Turn) Activity() string {
	switch {
	case t.Status != "":
		return t.Status
	case !t.Heard:
		return "Waiting for Nullify…"
	default:
		return "Working…"
	}
}

// Subtask is an open sub-task of a turn.
type Subtask struct {
	TaskID      string
	Description string
	Thought     string
}

// RunningTool is a server tool call that has started and not ended.
type RunningTool struct {
	TaskID      string
	ToolName    string
	DisplayName string
}

// Event is an input to Reduce.
type Event interface {
	isEvent()
}

// Sent reports that the user sent a message, which starts a turn. Text is what the transcript shows and Body is the
// message text as sent.
type Sent struct {
	RequestID string
	Text      string
	Body      string
	Declared  []string
	At        time.Time
}

// SendFailed reports that a message could not be sent.
type SendFailed struct {
	RequestID string
	Err       error
}

// Received carries one chat frame.
type Received struct {
	Frame chat.Frame
	At    time.Time
}

// LocalDone reports that a local tool call finished. Ran is set when the call ran on this computer.
type LocalDone struct {
	Call    chat.LocalToolCallFrame
	Ran     bool
	Outcome string
	Output  string
	Label   string
	Summary string
	Detail  []DetailLine
}

// ResultPosted reports the answer of the server to a posted local tool result.
type ResultPosted struct {
	CallID string
	Ran    bool
	Err    error
}

// Dropped reports that the connection dropped, so frames may have been lost. Lost is set when the connection will not
// come back, so there is no connection to stop the turn on.
type Dropped struct {
	Lost bool
}

// NotStarted reports that a local tool call did not start because CallBudget refused it with Reason.
type NotStarted struct {
	Call   chat.LocalToolCallFrame
	Label  string
	Reason error
}

// Interrupt reports that the user asked to stop the running turn.
type Interrupt struct {
	At time.Time
}

// HistoryProbed carries what the chat history says about a turn that had no frame for chat.ProbeAfter.
type HistoryProbed struct {
	RequestID string
	Probe     chat.HistoryProbe
	Err       error
	At        time.Time
}

// Tick reports the time while a turn runs, for the reply watchdogs. LocalBusy is set while a local tool call runs or
// waits for the user's approval.
type Tick struct {
	At        time.Time
	LocalBusy bool
}

func (Sent) isEvent()          {}
func (SendFailed) isEvent()    {}
func (Received) isEvent()      {}
func (LocalDone) isEvent()     {}
func (ResultPosted) isEvent()  {}
func (Dropped) isEvent()       {}
func (NotStarted) isEvent()    {}
func (Interrupt) isEvent()     {}
func (Tick) isEvent()          {}
func (HistoryProbed) isEvent() {}

// Effect is an action that the UI carries out for Reduce.
type Effect interface {
	isEffect()
}

// Print adds an item to the transcript.
type Print struct {
	Item Item
}

// RunLocal runs a local tool call.
type RunLocal struct {
	Call chat.LocalToolCallFrame
}

// PostResult posts the result of a local tool call. Ran is set when the call ran on this computer.
type PostResult struct {
	CallID string
	Result chat.LocalToolResult
	Ran    bool
}

// CancelTurn asks the server to stop a turn.
type CancelTurn struct {
	RequestID string
}

// StopLocal stops running local tool calls and closes their approval panels.
type StopLocal struct{}

// AskServer opens the approval panel of a server action.
type AskServer struct {
	Action chat.PendingActionFrame
}

// Settled closes the approval panel of a server action that has a result, also one given somewhere else.
type Settled struct {
	ActionID string
}

// Reconnect drops the chat connection and connects again, because it stopped delivering frames.
type Reconnect struct{}

// ProbeHistory reads the chat history for a turn that has had no frame for chat.ProbeAfter.
type ProbeHistory struct {
	RequestID string
	Body      string
	SentAt    time.Time
}

// Stalled reports that a turn ended because Nullify sent nothing for chat.StallLimit.
type Stalled struct {
	RequestID string
}

// Debug writes a debug log line.
type Debug struct {
	Message string
	CallID  string
	Err     error
}

func (Print) isEffect()        {}
func (RunLocal) isEffect()     {}
func (PostResult) isEffect()   {}
func (CancelTurn) isEffect()   {}
func (StopLocal) isEffect()    {}
func (AskServer) isEffect()    {}
func (Settled) isEffect()      {}
func (Reconnect) isEffect()    {}
func (Debug) isEffect()        {}
func (ProbeHistory) isEffect() {}
func (Stalled) isEffect()      {}

// Texts shown in the transcript.
const (
	InterruptedText = "Interrupted · What should Nullify do instead?"
	// StopUnconfirmedText follows InterruptedText when Nullify did not confirm the stop within chat.CancelWait.
	StopUnconfirmedText = "Nullify did not confirm the stop, so this reply was stopped here; later updates of it are not shown."
	DroppedText         = "The connection dropped during the reply, so it was stopped. Ask again to continue."
	NoReplyText         = "No reply from Nullify after 16 minutes. /resume to reload this chat."
	StalledText         = "Nullify did not answer within 2 minutes, so the reply was stopped. Ask again to continue."
	FromHistoryText     = "No update came from Nullify for this reply, so it was read from the chat history."
	// DoneVerb is the word of the line that closes a finished turn.
	DoneVerb = "Worked"
)

// Reduce applies ev to s and returns the new state and the effects to carry out. It does not change s.
func Reduce(s State, ev Event) (State, []Effect) {
	if t, ok := ev.(Tick); ok && isNoopTick(s, t) {
		return s, nil
	}
	s = s.clone()

	switch ev := ev.(type) {
	case Sent:
		s.ReplyComplete = false
		s.Turn = &Turn{RequestID: ev.RequestID, Body: ev.Body, Started: ev.At, LastFrame: ev.At, Guard: chat.NewCallGuard(ev.RequestID, ev.Declared)}
		s.Pending = nil
		return s, []Effect{Print{Item: UserItem{Text: ev.Text}}}
	case SendFailed:
		if s.Turn == nil || s.Turn.RequestID != ev.RequestID {
			return s, nil
		}
		s.Turn = nil
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeError, Text: chat.Sentence(ev.Err.Error())}}}
	case Received:
		return receive(s, ev)
	case LocalDone:
		return localDone(s, ev)
	case ResultPosted:
		return resultPosted(s, ev)
	case Dropped:
		if s.Turn == nil {
			return s, nil
		}
		effects := []Effect{StopLocal{}}
		if !ev.Lost {
			effects = append(effects, CancelTurn{RequestID: s.Turn.RequestID})
		}
		s.Turn = nil
		effects = append(effects, Print{Item: NoticeItem{Kind: NoticeError, Text: DroppedText}})
		return s, append(effects, pendingNotice(&s)...)
	case NotStarted:
		return notStarted(s, ev)
	case Interrupt:
		if s.Turn == nil || s.Turn.Cancelling {
			return s, nil
		}
		s.Turn.Cancelling = true
		s.Turn.CancelAt = ev.At
		s.Turn.Status = "Stopping…"
		return s, []Effect{StopLocal{}, CancelTurn{RequestID: s.Turn.RequestID}}
	case Tick:
		return tick(s, ev)
	case HistoryProbed:
		return historyProbed(s, ev)
	default:
		return s, nil
	}
}

func (s State) limitsTurns() bool { return !s.Agent && !s.EndsTurns }

func isNoopTick(s State, ev Tick) bool {
	if s.Turn == nil {
		return true
	}
	if s.Turn.Cancelling {
		return ev.At.Sub(s.Turn.CancelAt) < chat.CancelWait
	}
	if s.limitsTurns() && ev.At.Sub(s.Turn.Started) >= chat.TurnLimit {
		return false
	}
	if ev.LocalBusy {
		return false
	}
	quiet := ev.At.Sub(s.Turn.LastFrame)
	if quiet >= chat.StallLimit {
		return false
	}
	if quiet >= chat.ProbeAfter && !s.Turn.Probed {
		return false
	}
	return true
}

// tick runs the reply watchdogs. A stop that Nullify does not confirm within chat.CancelWait ends the turn here. A turn
// with no frame for chat.ProbeAfter reads the chat history once. A turn with no frame for chat.StallLimit ends, and
// the chat connects again in case the connection stopped delivering frames. A turn older than chat.TurnLimit ends.
func tick(s State, ev Tick) (State, []Effect) {
	if s.Turn == nil {
		return s, nil
	}
	if s.Turn.Cancelling {
		if ev.At.Sub(s.Turn.CancelAt) < chat.CancelWait {
			return s, nil
		}
		s.Turn = nil
		effects := []Effect{StopLocal{}, Print{Item: NoticeItem{Kind: NoticeDim, Text: InterruptedText + " " + StopUnconfirmedText}}}
		return s, append(effects, pendingNotice(&s)...)
	}
	if s.limitsTurns() && ev.At.Sub(s.Turn.Started) >= chat.TurnLimit {
		requestID := s.Turn.RequestID
		s.Turn = nil
		effects := []Effect{
			StopLocal{},
			CancelTurn{RequestID: requestID},
			Print{Item: NoticeItem{Kind: NoticeError, Text: NoReplyText}},
		}
		return s, append(effects, pendingNotice(&s)...)
	}
	if ev.LocalBusy {
		s.Turn.LastFrame = ev.At
		return s, nil
	}
	quiet := ev.At.Sub(s.Turn.LastFrame)
	if quiet >= chat.StallLimit {
		requestID := s.Turn.RequestID
		s.Turn = nil
		effects := []Effect{StopLocal{}, CancelTurn{RequestID: requestID}, Stalled{RequestID: requestID}, Reconnect{}}
		return s, append(effects, pendingNotice(&s)...)
	}
	if quiet >= chat.ProbeAfter && !s.Turn.Probed {
		s.Turn.Probed = true
		return s, []Effect{ProbeHistory{RequestID: s.Turn.RequestID, Body: s.Turn.Body, SentAt: s.Turn.Started}}
	}
	return s, nil
}

// historyProbed ends the turn with the reply that Nullify stored for it, and asks Nullify to stop the turn so that no
// part of it runs unseen, or says that the turn still waits.
func historyProbed(s State, ev HistoryProbed) (State, []Effect) {
	if s.Turn == nil || s.Turn.RequestID != ev.RequestID || s.Turn.Cancelling {
		return s, nil
	}
	switch {
	case ev.Err != nil:
		return s, []Effect{
			Debug{Message: "chat history probe failed", Err: ev.Err},
			Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.StillWaitingNotice}},
		}
	case ev.Probe.Reply != "":
		requestID := s.Turn.RequestID
		next, effects := endTurn(s, chat.TurnEnd{Ended: true, Status: chat.StatusFromHistory, Message: ev.Probe.Reply}, ev.At)
		return next, append([]Effect{CancelTurn{RequestID: requestID}}, effects...)
	case ev.Probe.Stored:
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.StillWaitingNotice}}}
	default:
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.NotStoredNotice}}}
	}
}

func receive(s State, ev Received) (State, []Effect) {
	if s.Turn != nil {
		s.Turn.LastFrame = ev.At
		s.Turn.Probed = false
	}

	switch f := ev.Frame.(type) {
	case chat.TitleFrame:
		s.Title = chat.SafeLine(f.Title)
		return s, nil
	case chat.ActionResultFrame:
		if shown, ok := s.ActionResults[f.ActionID]; ok && f.ActionID != "" && shown == f.ActionStatus {
			return s, nil
		}
		s.ActionResults[f.ActionID] = f.ActionStatus
		s.Pending = slices.DeleteFunc(s.Pending, func(p chat.PendingActionFrame) bool { return p.ActionID == f.ActionID })
		return s, []Effect{Settled{ActionID: f.ActionID}, Print{Item: actionResultItem(s, f)}}
	case chat.ErrorFrame:
		if f.ActionID != "" {
			return s, []Effect{Print{Item: NoticeItem{Kind: NoticeError, Text: "Could not approve " + s.actionName(f.ActionID) + ": " + chat.SafeLine(f.Message)}}}
		}
		if f.CancelRequestID != "" {
			return s, []Effect{Print{Item: NoticeItem{Kind: NoticeError, Text: "Could not stop: " + chat.SafeLine(f.Message)}}}
		}
	case chat.OversizedFrame:
		if s.Turn == nil {
			return s, nil
		}
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: fmt.Sprintf("… an update (%s) was too large to show here", chat.SafeLine(f.OriginalType))}}}
	}

	if s.Turn == nil {
		return s, nil
	}
	if end := chat.EndOfTurn(s.Turn.RequestID, ev.Frame); end.Ended {
		return endTurn(s, end, ev.At)
	}
	if chat.RequestIDOf(ev.Frame) != s.Turn.RequestID {
		return s, nil
	}

	t := s.Turn
	t.Heard = true
	switch f := ev.Frame.(type) {
	case chat.ResponseFrame:
		if t.Stream != f.Message {
			t.Stream = f.Message
			t.StreamVersion++
		}
	case chat.StatusMessageFrame:
		t.Status = chat.SafeLine(f.Message)
	case chat.ToolCallFrame:
		t.Status = chat.SafeLine(f.Message)
	case chat.SubtaskStartFrame:
		t.Subtasks = append(t.Subtasks, Subtask{TaskID: f.TaskID, Description: f.Label()})
	case chat.SubtaskThoughtFrame:
		for i := range t.Subtasks {
			if t.Subtasks[i].TaskID == f.TaskID {
				t.Subtasks[i].Thought = chat.SafeLine(f.Thought)
			}
		}
	case chat.SubtaskEndFrame:
		return s, subtaskEnd(t, f)
	case chat.ToolStartFrame:
		t.Tools = append(t.Tools, RunningTool{TaskID: f.TaskID, ToolName: f.ToolName, DisplayName: chat.SafeLine(f.DisplayName)})
	case chat.ToolResultFrame:
		return s, toolResult(t, f)
	case chat.AnswerCardsFrame:
		t.Cards = append(t.Cards, f.Cards...)
	case chat.ResultCardsFrame:
		t.Results = append(t.Results, f.Cards...)
	case chat.PendingActionFrame:
		s.ActionNames[f.ActionID] = chat.SafeLine(f.DisplayName)
		if s.Agent {
			return s, []Effect{AskServer{Action: f}}
		}
		s.Pending = append(s.Pending, f)
	case chat.LocalToolCallFrame:
		return s, localCall(t, f)
	}
	return s, nil
}

func subtaskEnd(t *Turn, f chat.SubtaskEndFrame) []Effect {
	description := "Background task"
	kept := t.Subtasks[:0:0]
	for _, sub := range t.Subtasks {
		if sub.TaskID == f.TaskID {
			description = sub.Description
			continue
		}
		kept = append(kept, sub)
	}
	t.Subtasks = kept

	summary := ""
	failed := f.Status == "Errored" || f.Status == "Failed"
	if failed {
		summary = "Failed"
	} else if f.DurationMs > 0 {
		summary = FormatElapsed(time.Duration(f.DurationMs) * time.Millisecond)
	}
	return []Effect{Print{Item: ToolItem{Activity: true, Failed: failed, Name: description, Summary: summary}}}
}

func toolResult(t *Turn, f chat.ToolResultFrame) []Effect {
	for i, tool := range t.Tools {
		if tool.TaskID == f.TaskID && tool.ToolName == f.ToolName {
			t.Tools = append(t.Tools[:i:i], t.Tools[i+1:]...)
			break
		}
	}

	nested := false
	for _, sub := range t.Subtasks {
		nested = nested || (f.TaskID != "" && sub.TaskID == f.TaskID)
	}
	return []Effect{Print{Item: ToolItem{
		Name:    chat.SafeLine(f.DisplayName),
		Summary: chat.SafeLine(f.Summary),
		Failed:  !f.Success,
		Nested:  nested,
	}}}
}

func localCall(t *Turn, f chat.LocalToolCallFrame) []Effect {
	admission, result := t.Guard.Admit(f)
	switch admission {
	case chat.AdmitRun:
		if t.Cancelling {
			denied := chat.LocalToolResult{RequestID: f.RequestID, Outcome: chat.OutcomeDenied, Output: "The user stopped this reply."}
			t.Guard.Done(f.CallID, denied)
			return []Effect{PostResult{CallID: f.CallID, Result: denied}}
		}
		return []Effect{RunLocal{Call: f}}
	case chat.AdmitRepost, chat.AdmitReject:
		return []Effect{PostResult{CallID: f.CallID, Result: result}}
	default:
		return []Effect{Debug{Message: "local tool call ignored", CallID: f.CallID}}
	}
}

func endTurn(s State, end chat.TurnEnd, at time.Time) (State, []Effect) {
	t := s.Turn
	s.ReplyComplete = end.Status == chat.StatusFinished || end.Status == chat.StatusFromHistory
	s.Turn = nil

	effects := []Effect{StopLocal{}}
	if s.ReplyComplete && end.Message != "" {
		effects = append(effects, Print{Item: AnswerItem{Markdown: end.Message}})
	}
	if len(t.Cards) > 0 {
		effects = append(effects, Print{Item: CardsItem{Cards: t.Cards}})
	}
	if len(t.Results) > 0 {
		effects = append(effects, Print{Item: ResultCardsItem{Cards: t.Results}})
	}

	switch end.Status {
	case chat.StatusFinished:
		effects = append(effects, Print{Item: DoneItem{Verb: DoneVerb, Elapsed: at.Sub(t.Started), At: at}})
	case chat.StatusFromHistory:
		effects = append(effects, Print{Item: NoticeItem{Kind: NoticeDim, Text: FromHistoryText}})
	case chat.StatusCancelled:
		effects = append(effects, Print{Item: NoticeItem{Kind: NoticeDim, Text: InterruptedText}})
	default:
		message := chat.SafeLine(end.Message)
		if message == "" {
			message = "Nullify could not finish this reply."
		}
		effects = append(effects, Print{Item: NoticeItem{Kind: NoticeError, Text: message}})
	}

	for _, action := range s.Pending {
		effects = append(effects, AskServer{Action: action})
	}
	s.Pending = nil
	return s, effects
}

func localDone(s State, ev LocalDone) (State, []Effect) {
	result := chat.LocalToolResult{RequestID: ev.Call.RequestID, Outcome: ev.Outcome, Output: ev.Output}
	if s.Turn != nil && s.Turn.RequestID == ev.Call.RequestID {
		s.Turn.Guard.Done(ev.Call.CallID, result)
	}

	return s, []Effect{
		Print{Item: ToolItem{
			Name:    ev.Label,
			Summary: ev.Summary,
			Failed:  ev.Outcome != chat.OutcomeOK,
			Detail:  ev.Detail,
		}},
		PostResult{CallID: ev.Call.CallID, Result: result, Ran: ev.Ran},
	}
}

// pendingNotice clears the server approvals of a turn that ended without its final frame and tells the user where to
// find them.
func pendingNotice(s *State) []Effect {
	n := len(s.Pending)
	s.Pending = nil
	switch n {
	case 0:
		return nil
	case 1:
		return []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: "1 action waits for your approval. Type /approvals to decide."}}}
	default:
		return []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: fmt.Sprintf("%d actions wait for your approval. Type /approvals to decide.", n)}}}
	}
}

// notStarted records a local tool call that may not start and posts its result.
func notStarted(s State, ev NotStarted) (State, []Effect) {
	result := chat.NotStarted(ev.Call)
	if s.Turn != nil && s.Turn.RequestID == ev.Call.RequestID {
		s.Turn.Guard.Done(ev.Call.CallID, result)
	}

	return s, []Effect{
		Print{Item: ToolItem{Name: ev.Label, Summary: "Not run: " + ev.Reason.Error(), Failed: true}},
		PostResult{CallID: ev.Call.CallID, Result: result},
	}
}

func resultPosted(s State, ev ResultPosted) (State, []Effect) {
	switch {
	case ev.Err == nil:
		return s, nil
	case errors.Is(ev.Err, chat.ErrCallNotAwaited) && ev.Ran:
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.NotAwaitedNotice}}}
	case errors.Is(ev.Err, chat.ErrCallNotAwaited), errors.Is(ev.Err, chat.ErrCallAnswered):
		return s, []Effect{Debug{Message: "local tool result not awaited", CallID: ev.CallID, Err: ev.Err}}
	default:
		return s, []Effect{Print{Item: NoticeItem{Kind: NoticeError, Text: chat.Sentence(ev.Err.Error())}}}
	}
}

func actionResultItem(s State, f chat.ActionResultFrame) Item {
	name := s.actionName(f.ActionID)
	result := chat.SafeLine(f.Result)
	if result == "" {
		result = chat.SafeLine(f.Message)
	}
	switch f.ActionStatus {
	case "executed", "approved":
		return NoticeItem{Kind: NoticeSuccess, Text: joinNonEmpty("Approved · "+name, result)}
	case "denied":
		return NoticeItem{Kind: NoticeDim, Text: "Denied · " + name}
	case chat.ActionCancelled:
		return NoticeItem{Kind: NoticeDim, Text: joinNonEmpty("Cancelled · "+name, result)}
	default:
		return NoticeItem{Kind: NoticeError, Text: joinNonEmpty("Failed · "+name, result)}
	}
}

func joinNonEmpty(head, tail string) string {
	if tail == "" {
		return head
	}
	return head + ": " + tail
}

func (s State) actionName(actionID string) string {
	if name := s.ActionNames[actionID]; name != "" {
		return name
	}
	return "the action"
}

func (s State) clone() State {
	names := make(map[string]string, len(s.ActionNames))
	for k, v := range s.ActionNames {
		names[k] = v
	}
	s.ActionNames = names
	results := make(map[string]string, len(s.ActionResults))
	for k, v := range s.ActionResults {
		results[k] = v
	}
	s.ActionResults = results
	s.Pending = append([]chat.PendingActionFrame(nil), s.Pending...)
	if s.Turn != nil {
		t := *s.Turn
		t.Subtasks = append([]Subtask(nil), t.Subtasks...)
		t.Tools = append([]RunningTool(nil), t.Tools...)
		t.Cards = append([]chat.AnswerCard(nil), t.Cards...)
		t.Results = append([]chat.ResultCard(nil), t.Results...)
		t.Guard = t.Guard.Clone()
		s.Turn = &t
	}
	return s
}
