package agentlink

import (
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/stretchr/testify/require"
)

func TestInputOrderWaitsForAMissingFrame(t *testing.T) {
	start := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	type step struct {
		sender string
		seq    int64
		at     time.Duration
		skip   bool
		want   []int64
		waits  bool
	}
	late := agentwire.StreamReorderWait
	tests := []struct {
		name  string
		steps []step
	}{
		{name: "in order", steps: []step{{seq: 1, want: []int64{1}}, {seq: 2, want: []int64{2}}}},
		{name: "two frames swap", steps: []step{{seq: 1, want: []int64{1}}, {seq: 3, waits: true}, {seq: 2, want: []int64{2, 3}}}},
		{name: "the first frame comes second", steps: []step{{seq: 2, waits: true}, {seq: 1, want: []int64{1, 2}}}},
		{name: "a frame that never comes", steps: []step{{seq: 1, want: []int64{1}}, {seq: 3, waits: true}, {seq: 4, at: late / 2, waits: true}, {skip: true, at: late, want: []int64{3, 4}}, {seq: 2, at: late}}},
		{name: "a wait that is not over", steps: []step{{seq: 2, waits: true}, {skip: true, at: late / 2}}},
		{name: "a frame sent again", steps: []step{{seq: 1, want: []int64{1}}, {seq: 1}, {seq: 3, waits: true}, {seq: 3}}},
		{name: "each viewer has its own order", steps: []step{{sender: "a", seq: 2, waits: true}, {sender: "b", seq: 1, want: []int64{1}}, {sender: "a", seq: 1, want: []int64{1, 2}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := newInputOrder()
			for _, s := range tt.steps {
				act := map[bool]func() ([]agentwire.StreamFrame, bool){
					true: func() ([]agentwire.StreamFrame, bool) { return o.skip(s.sender, start.Add(s.at)), false },
					false: func() ([]agentwire.StreamFrame, bool) {
						return o.take(agentwire.StreamFrame{Seq: s.seq, Actor: &agentwire.Actor{SenderID: s.sender}}, start.Add(s.at))
					},
				}[s.skip]
				ready, waits := act()
				var got []int64
				for _, f := range ready {
					got = append(got, f.Seq)
				}
				require.Equal(t, s.want, got)
				require.Equal(t, s.waits, waits)
			}
		})
	}
}
