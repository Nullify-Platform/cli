// Copied from nullify hyperdrive/pkg/lib/agentwire at 490c462796f by make fetch-agentwire. DO NOT EDIT.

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

// Reasons of stream close frames.
const (
	// StreamCloseNoViewers tells a host that the stream had no viewer for a
	// short time. A viewer that joins later opens it again.
	StreamCloseNoViewers = "no_viewers"
	// StreamCloseByViewer is the reason of the close frame that a host sends
	// back for a close frame from Nullify.
	StreamCloseByViewer = "closed_by_viewer"
	// StreamCloseUnauthorized tells a viewer that it lost the authority to
	// see the stream.
	StreamCloseUnauthorized = "unauthorized"
	// StreamCloseUnavailable tells a viewer that Nullify could not check its
	// authority. The viewer can join again.
	StreamCloseUnavailable = "unavailable"
	// StreamCloseSlowViewer tells a viewer that it did not read the frames
	// fast enough. The viewer can join again.
	StreamCloseSlowViewer = "slow_viewer"
	// StreamCloseIdle is the reason of a host that stopped a stream with no
	// activity for StreamIdleTimeout. A viewer that joins later opens it
	// again.
	StreamCloseIdle = "idle"
	// StreamCloseEnded tells a viewer that the stream or its session ended.
	StreamCloseEnded = "ended"
)

// StreamFrameTypes lists every stream frame type.
var StreamFrameTypes = []string{StreamFrameJoin, StreamFrameData, StreamFrameInput, StreamFrameResize, StreamFrameClose}

// StreamFrame is one frame of a viewer stream:
// {"action":"stream","type":"data","streamId":"...","seq":1,"data":"<base64>"}.
// Stream frames carry bytes and are not stored. Seq orders the frames of one
// sender on one stream: a host numbers its data frames from 1, and its close
// frame carries the seq of its last data frame. A receiver applies frames in
// seq order and applies a close only after the frames before it.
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
