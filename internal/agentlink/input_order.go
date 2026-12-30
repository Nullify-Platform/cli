package agentlink

import (
	"slices"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
)

const (
	// sendersKept is how many senders of one stream the host remembers.
	sendersKept = 64
	// maxHeldInput is how many frames of a sender wait for a missing one.
	maxHeldInput = 64
)

// inputOrder puts the input and resize frames of each viewer connection of a
// stream in seq order. A viewer numbers its frames from 1 on each connection,
// and Nullify names the connection in Actor.SenderID. Nullify can deliver the
// frames out of order, so a frame after a missing seq waits. The caller calls
// skip StreamReorderWait after a frame starts to wait, because a frame that
// Nullify refused never comes.
type inputOrder struct {
	senders map[string]*senderInput
	clock   int64
}

type senderInput struct {
	applied  int64
	lastSeen int64
	held     []heldInput
}

type heldInput struct {
	frame agentwire.StreamFrame
	since time.Time
}

func newInputOrder() *inputOrder {
	return &inputOrder{senders: map[string]*senderInput{}}
}

func senderOf(f agentwire.StreamFrame) string {
	if f.Actor == nil {
		return ""
	}
	return f.Actor.SenderID
}

// take returns the frames to apply now that f came, in order, and whether f
// waits for a missing frame. A frame that was applied before returns none.
func (o *inputOrder) take(f agentwire.StreamFrame, now time.Time) (ready []agentwire.StreamFrame, waits bool) {
	o.clock++
	s := o.sender(senderOf(f))
	s.lastSeen = o.clock
	at, held := slices.BinarySearchFunc(s.held, f.Seq, func(h heldInput, seq int64) int { return int(h.frame.Seq - seq) })
	if f.Seq <= s.applied || held {
		return nil, false
	}
	s.held = slices.Insert(s.held, at, heldInput{frame: f, since: now})
	if len(s.held) > maxHeldInput {
		s.applied = s.held[0].frame.Seq - 1
	}
	ready = s.release()
	return ready, f.Seq > s.applied
}

// skip gives up on the seqs that the frames of a sender have waited for since
// before now less StreamReorderWait, and returns the frames to apply.
func (o *inputOrder) skip(sender string, now time.Time) []agentwire.StreamFrame {
	s := o.senders[sender]
	if s == nil {
		return nil
	}
	for i, h := range slices.Backward(s.held) {
		if now.Sub(h.since) >= agentwire.StreamReorderWait {
			var ready []agentwire.StreamFrame
			for _, h := range s.held[:i+1] {
				ready = append(ready, h.frame)
			}
			s.applied = h.frame.Seq
			s.held = slices.Delete(s.held, 0, i+1)
			return append(ready, s.release()...)
		}
	}
	return nil
}

// release returns the held frames that follow the last applied one.
func (s *senderInput) release() []agentwire.StreamFrame {
	var ready []agentwire.StreamFrame
	for len(s.held) > 0 && s.held[0].frame.Seq == s.applied+1 {
		ready = append(ready, s.held[0].frame)
		s.applied++
		s.held = s.held[1:]
	}
	return ready
}

func (o *inputOrder) sender(id string) *senderInput {
	if s := o.senders[id]; s != nil {
		return s
	}
	if len(o.senders) >= sendersKept {
		oldest := ""
		for k, v := range o.senders {
			if oldest == "" || v.lastSeen < o.senders[oldest].lastSeen {
				oldest = k
			}
		}
		delete(o.senders, oldest)
	}
	s := &senderInput{}
	o.senders[id] = s
	return s
}
