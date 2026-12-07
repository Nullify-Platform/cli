package chat

import "time"

// Reply watchdogs, which stop waiting for a reply that has gone quiet or runs too long.
const (
	// StallLimit is the longest time a reply can run without a frame.
	StallLimit = 120 * time.Second
	// TurnLimit is the longest time a reply can run before the client stops waiting for it.
	TurnLimit = 16 * time.Minute
)

// TurnEnd is how a frame ends a turn.
type TurnEnd struct {
	// Ended is set when the frame ends the turn.
	Ended bool
	// Status is the final status: StatusFinished, StatusErrored, StatusSurrendered or StatusCancelled.
	Status string
	// Message is the final reply, or the error text.
	Message string
}

// EndOfTurn reports whether f ends turn requestID. A turn ends on its chat.response with a final status, or on its
// chat.error that answers neither an approval nor a stop.
func EndOfTurn(requestID string, f Frame) TurnEnd {
	switch f := f.(type) {
	case ResponseFrame:
		if f.RequestID != requestID || f.Status == StatusInProgress || f.Status == "" {
			return TurnEnd{}
		}
		return TurnEnd{Ended: true, Status: f.Status, Message: f.Message}
	case ErrorFrame:
		if f.RequestID != requestID || f.ActionID != "" || f.CancelRequestID != "" || f.Status == StatusInProgress {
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
