package chat

import (
	"context"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/logger"
)

// ErrConnectionDropped reports that the connection dropped while a reply was running. The client stops the turn,
// because local tool calls sent while it was away cannot be recovered.
var ErrConnectionDropped = errors.New("the connection dropped during the reply, so it was stopped; ask again to continue")

// LocalToolOutcome is the result of one local tool call.
type LocalToolOutcome struct {
	// Outcome is OutcomeOK, OutcomeError or OutcomeDenied.
	Outcome string
	// Output is what Nullify receives.
	Output string
	// Summary is one line for the user.
	Summary string
	// Ran is set when the tool ran on this computer. It is false for a call that was refused or invalid.
	Ran bool
}

// LocalToolHandler runs one admitted local tool call. ctx ends when the server stops waiting for the call.
type LocalToolHandler func(ctx context.Context, call LocalToolCallFrame) LocalToolOutcome

// Turn is one message for RunTurn.
type Turn struct {
	ChatID  string
	Message Message
	// Handle runs local tool calls. It may be nil when the message declares no local tools.
	Handle LocalToolHandler
	// Progress receives one-line progress updates. It may be nil.
	Progress func(line string)
	// Now returns the current local time. RunTurn adds the server clock offset of the session to it before it compares
	// it with the deadline of a local tool call.
	Now func() time.Time
	// CancelWait is how long RunTurn waits for the server to confirm a stop.
	CancelWait time.Duration
	// ProbeAfter is the time without a frame after which RunTurn reads the chat history once, see ProbeAfter. Zero
	// turns the probe off.
	ProbeAfter time.Duration
	// StallLimit is the longest time without a frame before RunTurn stops the turn with ErrReplyStalled.
	StallLimit time.Duration
	// TurnLimit is the longest time the turn can run before RunTurn stops it with ErrNoReply.
	TurnLimit time.Duration
}

// TurnResult is the outcome of RunTurn.
type TurnResult struct {
	ChatID         string           `json:"chatId"`
	RequestID      string           `json:"requestId"`
	Status         string           `json:"status"`
	Reply          string           `json:"reply"`
	ToolCalls      []TurnToolCall   `json:"toolCalls"`
	PendingActions []PendingSummary `json:"pendingActions"`
	Cards          []AnswerCard     `json:"cards"`
	// Sent is set when the message reached Nullify, so the chat holds it.
	Sent bool `json:"-"`
}

// TurnToolCall is one tool call of a turn.
type TurnToolCall struct {
	Name    string `json:"name"`
	Local   bool   `json:"local"`
	Success bool   `json:"success"`
	Summary string `json:"summary"`
}

// PendingSummary is one server action that waits for approval.
type PendingSummary struct {
	ActionID    string `json:"actionId"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
}

// RunTurn sends one message and waits for the end of its turn. It runs the turn's local tool calls with t.Handle,
// one at a time, and posts their results. After t.ProbeAfter without a frame it reads the chat history once: a reply
// that Nullify stored after the message ends the turn with StatusFromHistory, and otherwise RunTurn says that it still
// waits. When ctx ends, no frame comes for t.StallLimit or the turn runs for t.TurnLimit, it asks the server to stop
// the turn and waits up to t.CancelWait for the stop.
func RunTurn(ctx context.Context, sess *Session, results *REST, t Turn) (TurnResult, error) {
	res := TurnResult{
		ChatID:         t.ChatID,
		RequestID:      t.Message.RequestID,
		ToolCalls:      []TurnToolCall{},
		PendingActions: []PendingSummary{},
		Cards:          []AnswerCard{},
	}

	var declared []string
	for _, d := range t.Message.LocalTools {
		declared = append(declared, d.Name)
	}
	guard := NewCallGuard(t.Message.RequestID, declared)
	localNow := t.Now
	t.Now = func() time.Time { return localNow().Add(sess.ClockOffset()) }
	progress := func(line string) {
		if t.Progress != nil {
			t.Progress(line)
		}
	}

	sentAt := t.Now()
	if err := sess.SendMessage(ctx, t.Message); err != nil {
		return res, fmt.Errorf("send message: %w", err)
	}
	res.Sent = true

	stall := time.NewTimer(t.StallLimit)
	defer stall.Stop()
	limit := time.NewTimer(t.TurnLimit)
	defer limit.Stop()
	probe := time.NewTimer(t.ProbeAfter)
	defer probe.Stop()
	if t.ProbeAfter <= 0 {
		probe.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return stopTurn(sess, t, res, ctx.Err())
		case <-probe.C:
			if reply, ok := probeHistory(ctx, sess, results, t, sentAt, progress); ok {
				cancelCtx, cancel := context.WithTimeout(context.Background(), t.CancelWait)
				if err := sess.CancelTurn(cancelCtx, t.Message.RequestID); err != nil {
					logger.L(ctx).Warn("could not stop the reply that was read from the chat history",
						logger.String("requestId", t.Message.RequestID), logger.Err(err))
				}
				cancel()
				res.Status, res.Reply = StatusFromHistory, reply
				return res, nil
			}
		case <-stall.C:
			return stopTurn(sess, t, res, fmt.Errorf("%w (chat %s, request %s)", ErrReplyStalled, t.ChatID, t.Message.RequestID))
		case <-limit.C:
			return stopTurn(sess, t, res, ErrNoReply)
		case ev, ok := <-sess.Events():
			if !ok {
				return res, ErrClosed
			}
			switch ev := ev.(type) {
			case Fatal:
				return res, ev.Err
			case Connected:
				if ev.Resumed && !ev.Planned && !ev.Replayed {
					cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					_ = sess.CancelTurn(cancelCtx, t.Message.RequestID)
					cancel()
					return res, ErrConnectionDropped
				}
			case Reconnecting:
				progress(fmt.Sprintf("Reconnecting to Nullify (%d/%d)…", ev.Attempt, ev.Max))
			case ClockSkew:
				progress(ClockSkewNotice)
			case FrameEvent:
				stall.Reset(t.StallLimit)
				if t.ProbeAfter > 0 {
					probe.Reset(t.ProbeAfter)
				}
				if end := EndOfTurn(t.Message.RequestID, ev.Frame); end.Ended {
					res.Status, res.Reply = end.Status, end.Message
					return res, nil
				}
				if RequestIDOf(ev.Frame) != t.Message.RequestID {
					continue
				}
				res = recordFrame(ctx, results, t, guard, res, ev.Frame, progress)
				stall.Reset(t.StallLimit)
				if t.ProbeAfter > 0 {
					probe.Reset(t.ProbeAfter)
				}
			}
		}
	}
}

// probeHistory reads the chat history once for the reply of a turn that has had no frame for a while. It returns the
// reply and true when Nullify stored one after the message, and otherwise reports that the turn still waits.
func probeHistory(ctx context.Context, sess *Session, results *REST, t Turn, sentAt time.Time, progress func(string)) (string, bool) {
	history, err := results.History(ctx, t.ChatID, 20)
	if err != nil {
		logger.L(ctx).Debug("chat history probe failed", logger.String("requestId", t.Message.RequestID), logger.Err(err))
		progress(StillWaitingNotice)
		return "", false
	}

	found := FindReply(history, t.Message.Text, sentAt, sess.ClockMeasured())
	logger.L(ctx).Debug("chat history probe", logger.String("requestId", t.Message.RequestID),
		logger.Any("stored", found.Stored), logger.Int("replyBytes", len(found.Reply)))
	switch {
	case found.Reply != "":
		return found.Reply, true
	case found.Stored:
		progress(StillWaitingNotice)
	default:
		progress(NotStoredNotice)
	}
	return "", false
}

func recordFrame(ctx context.Context, results *REST, t Turn, guard *CallGuard, res TurnResult, f Frame, progress func(string)) TurnResult {
	switch f := f.(type) {
	case StatusMessageFrame:
		progress(SafeLine(f.Message))
	case ToolStartFrame:
		progress(SafeLine(f.DisplayName) + "…")
	case ToolResultFrame:
		res.ToolCalls = append(res.ToolCalls, TurnToolCall{Name: SafeLine(f.DisplayName), Success: f.Success, Summary: SafeLine(f.Summary)})
	case AnswerCardsFrame:
		res.Cards = append(res.Cards, f.Cards...)
	case PendingActionFrame:
		res.PendingActions = append(res.PendingActions, PendingSummary{
			ActionID:    f.ActionID,
			DisplayName: SafeLine(f.DisplayName),
			Description: SafeLine(f.Description),
		})
	case LocalToolCallFrame:
		res = runLocalCall(ctx, results, t, guard, res, f, progress)
	}
	return res
}

func runLocalCall(ctx context.Context, results *REST, t Turn, guard *CallGuard, res TurnResult, f LocalToolCallFrame, progress func(string)) TurnResult {
	admission, result := guard.Admit(f)
	switch admission {
	case AdmitIgnore:
		return res
	case AdmitRepost, AdmitReject:
		submitLocalResult(ctx, results, t.ChatID, f.CallID, result, false, progress)
		return res
	}

	budget, err := CallBudget(f.Deadline, t.Now())
	if err != nil {
		return skipLocalCall(ctx, results, t, guard, res, f, err, progress)
	}

	callCtx, cancel := context.WithTimeout(ctx, budget)
	outcome := t.Handle(callCtx, f)
	cancel()

	result = LocalToolResult{RequestID: f.RequestID, Outcome: outcome.Outcome, Output: outcome.Output}
	guard.Done(f.CallID, result)
	res.ToolCalls = append(res.ToolCalls, TurnToolCall{
		Name:    f.ToolName,
		Local:   true,
		Success: outcome.Outcome == OutcomeOK,
		Summary: outcome.Summary,
	})
	progress(outcome.Summary)

	submitLocalResult(ctx, results, t.ChatID, f.CallID, result, outcome.Ran, progress)
	return res
}

// skipLocalCall records a call that may not start because its deadline is too near or has passed, and posts its
// result.
func skipLocalCall(ctx context.Context, results *REST, t Turn, guard *CallGuard, res TurnResult, f LocalToolCallFrame, reason error, progress func(string)) TurnResult {
	result := NotStarted(f)
	guard.Done(f.CallID, result)

	summary := "Not run: " + reason.Error()
	res.ToolCalls = append(res.ToolCalls, TurnToolCall{Name: f.ToolName, Local: true, Summary: summary})
	progress(summary)

	submitLocalResult(ctx, results, t.ChatID, f.CallID, result, false, progress)
	return res
}

func submitLocalResult(ctx context.Context, results *REST, chatID, callID string, result LocalToolResult, ran bool, progress func(string)) {
	err := results.SubmitResult(ctx, chatID, callID, result)
	switch {
	case err == nil:
	case errors.Is(err, ErrCallNotAwaited) && ran:
		progress(NotAwaitedNotice)
	case errors.Is(err, ErrCallAnswered), errors.Is(err, ErrCallNotAwaited):
		logger.L(ctx).Debug("local tool result not awaited", logger.String("callId", callID), logger.Err(err))
	default:
		progress("✗ " + Sentence(SafeLine(err.Error())))
	}
}

// NotAwaitedNotice is the line shown when the server stopped waiting for a call that already ran.
const NotAwaitedNotice = "Nullify stopped waiting for this result; the action already ran on your computer."

func stopTurn(sess *Session, t Turn, res TurnResult, cause error) (TurnResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), t.CancelWait)
	defer cancel()

	if err := sess.CancelTurn(ctx, t.Message.RequestID); err != nil {
		res.Status = StatusCancelled
		return res, cause
	}
	for {
		select {
		case <-ctx.Done():
			res.Status = StatusCancelled
			return res, cause
		case ev, ok := <-sess.Events():
			if !ok {
				res.Status = StatusCancelled
				return res, cause
			}
			frame, isFrame := ev.(FrameEvent)
			if !isFrame {
				continue
			}
			if end := EndOfTurn(t.Message.RequestID, frame.Frame); end.Ended {
				res.Status, res.Reply = end.Status, end.Message
				return res, cause
			}
		}
	}
}

// Sentence returns s with its first letter in upper case, to show an error message as a sentence.
func Sentence(s string) string {
	if s == "" {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[size:]
}
