package agentlink

import "github.com/nullify-platform/cli/internal/agentwire"

// sendersKept is how many senders of one stream the host remembers.
const sendersKept = 64

// inputOrder keeps the input and resize frames of each viewer connection of
// a stream in seq order. A viewer numbers its frames from 1 on each
// connection, and Nullify names the connection in Actor.SenderID. The host
// applies the frames of a sender as they arrive and drops a frame whose seq
// is not after the last one it applied. It never waits for a missing seq.
type inputOrder struct {
	senders map[string]*senderInput
	clock   int64
}

type senderInput struct {
	applied  int64
	lastSeen int64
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

// take reports whether to apply f, and records its seq as the last applied
// of its sender when it does. A duplicate or stale frame returns false.
func (o *inputOrder) take(f agentwire.StreamFrame) bool {
	o.clock++
	s := o.sender(senderOf(f))
	s.lastSeen = o.clock
	if f.Seq <= s.applied {
		return false
	}
	s.applied = f.Seq
	return true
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
