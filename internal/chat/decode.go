package chat

import (
	"encoding/json"
	"fmt"
)

var frameDecoders = map[string]func(json.RawMessage) (Frame, error){
	ResponseFrame{}.FrameType():           decodeAs[ResponseFrame],
	ErrorFrame{}.FrameType():              decodeAs[ErrorFrame],
	StatusMessageFrame{}.FrameType():      decodeAs[StatusMessageFrame],
	ToolCallFrame{}.FrameType():           decodeAs[ToolCallFrame],
	SubtaskStartFrame{}.FrameType():       decodeAs[SubtaskStartFrame],
	SubtaskThoughtFrame{}.FrameType():     decodeAs[SubtaskThoughtFrame],
	SubtaskEndFrame{}.FrameType():         decodeAs[SubtaskEndFrame],
	ToolStartFrame{}.FrameType():          decodeAs[ToolStartFrame],
	ToolResultFrame{}.FrameType():         decodeAs[ToolResultFrame],
	PendingActionFrame{}.FrameType():      decodeAs[PendingActionFrame],
	ActionResultFrame{}.FrameType():       decodeAs[ActionResultFrame],
	TitleFrame{}.FrameType():              decodeAs[TitleFrame],
	AnswerCardsFrame{}.FrameType():        decodeAs[AnswerCardsFrame],
	ResultCardsFrame{}.FrameType():        decodeAs[ResultCardsFrame],
	LocalToolCallFrame{}.FrameType():      decodeAs[LocalToolCallFrame],
	OversizedFrame{}.FrameType():          decodeAs[OversizedFrame],
	SubscriptionCursorFrame{}.FrameType(): decodeAs[SubscriptionCursorFrame],
	SubscriptionErrorFrame{}.FrameType():  decodeAs[SubscriptionErrorFrame],
}

// Decode returns the typed frame of env. An unknown type returns an UnknownFrame, so a new server frame cannot break
// this client.
func Decode(env Envelope) (Frame, error) {
	if env.V != ProtocolVersion {
		return nil, fmt.Errorf("%w: version %d", ErrProtocolVersion, env.V)
	}

	decode, ok := frameDecoders[env.Type]
	if !ok {
		return UnknownFrame{Type: env.Type}, nil
	}

	frame, err := decode(env.Data)
	if err != nil {
		return nil, fmt.Errorf("decode %s frame: %w", env.Type, err)
	}
	return frame, nil
}

func decodeAs[T Frame](data json.RawMessage) (Frame, error) {
	var frame T
	if len(data) == 0 || string(data) == "null" {
		return frame, nil
	}
	if err := json.Unmarshal(data, &frame); err != nil {
		return nil, err
	}
	return frame, nil
}
