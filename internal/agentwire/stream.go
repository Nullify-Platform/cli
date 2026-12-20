// Copied from nullify hyperdrive/pkg/lib/agentwire at 0e3937f0161 by make fetch-agentwire. DO NOT EDIT.

package agentwire

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Stream frame types. A viewer joins a stream, the host sends data, and a
// viewer with authority sends input and resize. Either side closes it.
const (
	StreamFrameJoin   = "join"
	StreamFrameData   = "data"
	StreamFrameInput  = "input"
	StreamFrameResize = "resize"
	StreamFrameClose  = "close"
)

// StreamFrameTypes lists every stream frame type.
var StreamFrameTypes = []string{StreamFrameJoin, StreamFrameData, StreamFrameInput, StreamFrameResize, StreamFrameClose}

// StreamFrame is one frame of a viewer stream:
// {"action":"stream","type":"data","streamId":"...","seq":1,"data":"<base64>"}.
// Stream frames carry bytes and are not stored.
type StreamFrame struct {
	Action   string `json:"action"`
	Type     string `json:"type"`
	StreamID string `json:"streamId"`
	Seq      int64  `json:"seq,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Actor is the viewer that sent the frame. Nullify sets it on every
	// viewer frame it forwards to a host; host frames have none.
	Actor *Actor `json:"actor,omitempty"`
}

// Validate checks the frame type, the stream id and the fields the type
// needs.
func (f StreamFrame) Validate() error {
	if f.Action != ActionStream {
		return invalid("action %q is not %q", f.Action, ActionStream)
	}
	if !slices.Contains(StreamFrameTypes, f.Type) {
		return fmt.Errorf("%w: stream frame %q", ErrUnknownType, f.Type)
	}
	if err := requireField("streamId", f.StreamID); err != nil {
		return err
	}
	if f.Actor != nil {
		if err := f.Actor.Validate(); err != nil {
			return err
		}
	}
	switch f.Type {
	case StreamFrameData, StreamFrameInput:
		if len(f.Data) == 0 {
			return invalid("a %s frame needs data", f.Type)
		}
		if len(f.Data) > MaxStreamDataBytes {
			return fmt.Errorf("%w: %d data bytes is over %d", ErrTooLarge, len(f.Data), MaxStreamDataBytes)
		}
	case StreamFrameResize:
		if f.Cols < 1 || f.Rows < 1 {
			return invalid("a resize frame needs cols and rows of 1 or more")
		}
	}
	return nil
}

// DecodeStreamFrame parses and validates one stream frame.
func DecodeStreamFrame(raw []byte) (StreamFrame, error) {
	if len(raw) > MaxMessageBytes {
		return StreamFrame{}, fmt.Errorf("%w: %d bytes is over %d", ErrTooLarge, len(raw), MaxMessageBytes)
	}
	var f StreamFrame
	if err := json.Unmarshal(raw, &f); err != nil {
		return StreamFrame{}, invalid("stream frame is not JSON: %v", err)
	}
	if err := f.Validate(); err != nil {
		return StreamFrame{}, err
	}
	return f, nil
}
