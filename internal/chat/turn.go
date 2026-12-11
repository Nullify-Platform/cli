package chat

import (
	"strings"
	"time"
)

// Reply watchdogs, which stop waiting for a reply that has gone quiet or runs too long.
const (
	// ProbeAfter is the time without a frame after which the client reads the chat history once, to find a reply that
	// Nullify stored but did not send.
	ProbeAfter = 30 * time.Second
	// StallLimit is the longest time a reply can run without a frame.
	StallLimit = 120 * time.Second
	// TurnLimit is the longest time a reply can run before the client stops waiting for it.
	TurnLimit = 16 * time.Minute
	// CancelWait is the longest time the client waits for Nullify to confirm a stop before it stops the turn itself.
	CancelWait = 5 * time.Second
)

// StatusFromHistory is the status of a turn that ended with a reply read from the chat history, because no frame
// brought the end of the turn. The client does not know if the reply finished or failed.
const StatusFromHistory = "From history"

// StillWaitingNotice is shown when a turn has had no frame for ProbeAfter and the history holds no reply yet.
const StillWaitingNotice = "No update from Nullify for 30 s; still waiting."

// NotStoredNotice is shown when a turn has had no frame for ProbeAfter and the history does not hold its message.
const NotStoredNotice = "No update from Nullify for 30 s, and Nullify has not stored your message yet; still waiting."

// TurnEnd is how a frame ends a turn.
type TurnEnd struct {
	// Ended is set when the frame ends the turn.
	Ended bool
	// Status is the final status: StatusFinished, StatusErrored, StatusSurrendered or StatusCancelled.
	Status string
	// Message is the final reply, or the error text.
	Message string
}

// EndOfTurn reports whether f ends turn requestID. A turn ends on its chat.response with a final status, or on a
// chat.error that answers neither an approval nor a stop and names this turn or no turn. Nullify sends a failure of a
// turn that it could not start or finish without a request id, and only one turn of this client runs at a time.
func EndOfTurn(requestID string, f Frame) TurnEnd {
	switch f := f.(type) {
	case ResponseFrame:
		if f.RequestID != requestID || f.Status == StatusInProgress || f.Status == "" {
			return TurnEnd{}
		}
		return TurnEnd{Ended: true, Status: f.Status, Message: f.Message}
	case ErrorFrame:
		if (f.RequestID != requestID && f.RequestID != "") || f.ActionID != "" || f.CancelRequestID != "" || f.Status == StatusInProgress {
			return TurnEnd{}
		}
		status := f.Status
		if status == "" || status == StatusFinished {
			status = StatusErrored
		}
		return TurnEnd{Ended: true, Status: status, Message: f.Message}
	default:
		return TurnEnd{}
	}
}

// RequestIDOf returns the turn that f belongs to, or "" when the frame names none.
func RequestIDOf(f Frame) string {
	switch f := f.(type) {
	case ResponseFrame:
		return f.RequestID
	case ErrorFrame:
		return f.RequestID
	case StatusMessageFrame:
		return f.RequestID
	case ToolCallFrame:
		return f.RequestID
	case SubtaskStartFrame:
		return f.RequestID
	case SubtaskThoughtFrame:
		return f.RequestID
	case SubtaskEndFrame:
		return f.RequestID
	case ToolStartFrame:
		return f.RequestID
	case ToolResultFrame:
		return f.RequestID
	case PendingActionFrame:
		return f.RequestID
	case TitleFrame:
		return f.RequestID
	case AnswerCardsFrame:
		return f.RequestID
	case ResultCardsFrame:
		return f.RequestID
	case LocalToolCallFrame:
		return f.RequestID
	default:
		return ""
	}
}

// HistoryProbe is what the chat history says about a turn that has had no frame for a while.
type HistoryProbe struct {
	// Stored is set when the history holds the message of the turn.
	Stored bool
	// Reply is the Nullify reply stored after that message, or "" when there is none yet.
	Reply string
}

// historyWindow is how far before the send a stored message may be dated and still count as the message of the
// turn. It allows for a clock difference that the client could not measure.
const historyWindow = 5 * time.Minute

// replySlack is how far before the send a stored reply may be dated and still count as the reply of the turn, when
// the client measured the clock offset. The send time is then in Nullify's clock, so a reply to an earlier message
// with the same text is dated before it. With no measured offset, historyWindow applies to the reply too.
const replySlack = 10 * time.Second

// FindReply looks in history, oldest first, for the last user message with the text body that is dated no earlier
// than historyWindow before sentAt and has no reply dated more than replySlack before sentAt, and for the Nullify reply
// that comes right after it. clockMeasured is set when sentAt is in Nullify's clock; otherwise a reply may be dated up
// to historyWindow before sentAt. A message with no readable date counts.
func FindReply(history []HistoryMessage, body string, sentAt time.Time, clockMeasured bool) HistoryProbe {
	want, slack := strings.TrimSpace(body), historyWindow
	if clockMeasured {
		slack = replySlack
	}
	at := -1
	for i, h := range history {
		if h.IsNullify || strings.TrimSpace(h.Body) != want || datedBefore(h, sentAt.Add(-historyWindow)) {
			continue
		}
		if reply, ok := replyTo(history[i+1:]); ok && datedBefore(reply, sentAt.Add(-slack)) {
			continue
		}
		at = i
	}
	if at < 0 {
		return HistoryProbe{}
	}
	if reply, ok := replyTo(history[at+1:]); ok {
		return HistoryProbe{Stored: true, Reply: reply.Body}
	}
	return HistoryProbe{Stored: true}
}

// replyTo returns the first Nullify message of history that comes before the next user message.
func replyTo(history []HistoryMessage) (HistoryMessage, bool) {
	if len(history) == 0 || !history[0].IsNullify {
		return HistoryMessage{}, false
	}
	return history[0], true
}

// datedBefore reports whether h has a readable date before t.
func datedBefore(h HistoryMessage, t time.Time) bool {
	created, err := time.Parse(time.RFC3339, h.CreatedAt)
	return err == nil && created.Before(t)
}
