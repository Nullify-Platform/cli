// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Stream frame types. The host sends data, and a viewer with authority sends
// input and resize. Either side closes the stream. A viewer joins a stream
// with the stream.join agent message, not with a stream frame.
const (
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
	// The person who opened an Endable stream sends it to end the source.
	StreamCloseEnded = "ended"
	// StreamCloseSourceGone is the reason of a host whose browser stopped
	// while the session runs. A viewer that joins later opens the stream
	// again.
	StreamCloseSourceGone = "source_gone"
	// StreamCloseExpired tells a viewer that its stream grant expired before
	// it renewed the grant with stream.join. The viewer can join again.
	StreamCloseExpired = "expired"
	// StreamCloseRateLimited tells a host that Nullify refused too many of
	// its frames in a short time. The host stops the stream. Nullify closes
	// the connection of a host that keeps sending.
	StreamCloseRateLimited = "rate_limited"
)

// StreamFrameTypes lists every stream frame type.
var StreamFrameTypes = []string{StreamFrameData, StreamFrameInput, StreamFrameResize, StreamFrameClose}

// StreamFrame is one frame of a viewer stream:
// {"action":"stream","type":"data","streamId":"...","epoch":1,"seq":1,"data":"<base64>"}.
// Stream frames carry bytes and are not stored.
//
// Epoch is the run of the stream on its host: stream.open names it, and each
// re-open of the stream increments it. A host sends its data and close frames
// with the epoch of the run, and numbers its data frames from 1 in each
// epoch; its close frame carries the seq of its last data frame. Nullify
// drops a host frame of an epoch that is not the current one, and stamps the
// current epoch on every frame it sends to the host. A host ignores a frame
// of an epoch older than its run.
//
// A viewer numbers its input and resize frames from 1 on each connection,
// with no reset at a new epoch. Nullify stamps the viewer's sender id in
// Actor. A viewer joins the input and resizes of each 100 ms into one frame:
// Nullify accepts at most 10 input and resize frames a second on a stream,
// from all its viewers together. Nullify drops a resize from a view-only
// viewer with no reply.
//
// A viewer renews its grant every StreamGrantRenewal, and the renewal is
// also how it finds a new epoch. A no-viewer close can cross a join at the
// end of the no-viewer grace: the viewer then holds a grant on the closed
// epoch and gets no frames until its next renewal, at most
// StreamGrantRenewal later, which opens the next epoch.
//
// A receiver applies the frames of each sender (the host for data, each
// sender id for input and resize) in seq order. Nullify can deliver frames out
// of order, so a receiver that finds a seq missing holds the later frames for
// at most StreamReorderWait. Then it goes on without the missing one: Nullify
// refuses some frames (over a cap, after a grant ended, of an old epoch), so a
// seq can be missing for good. It drops a frame at or below the last seq that
// it applied, which is a frame sent again. A host that lost its connection
// sends its last data frames again with the same seq on the next one, and a
// viewer that got host_gone for a frame sends that frame and the later ones
// again with the same seq. A sender's seq goes on when input crosses into a new
// epoch. For data frames the last seq starts again at each epoch. A close takes
// effect after the frames of its sender that arrived before it.
type StreamFrame struct {
	Action   string `json:"action"`
	Type     string `json:"type"`
	StreamID string `json:"streamId"`
	Epoch    int64  `json:"epoch,omitempty"`
	Seq      int64  `json:"seq,omitempty"`
	Data     []byte `json:"data,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// To is the sender id of the one viewer that a data frame of a host is
	// for. Nullify sends a frame with no To to every viewer.
	To string `json:"to,omitempty"`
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
	if f.To != "" && f.Type != StreamFrameData {
		return invalid("only a data frame names the viewer it is for")
	}
	if f.Epoch < 0 {
		return invalid("epoch must be 0 or more")
	}
	switch f.Type {
	case StreamFrameData, StreamFrameInput, StreamFrameResize:
		if f.Seq < 1 {
			return invalid("a %s frame needs a seq of 1 or more", f.Type)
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
