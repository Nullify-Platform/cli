package providerhome

import (
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestSubscriptionCapacity(t *testing.T) {
	for _, tc := range []struct {
		data, state string
		want        int
	}{
		{`[{"profile":"one","windows":[{"window":"Current week","used_percent":61.5},{"window":"Current session","used_percent":90}]}]`, "available", 10},
		{`[{"profile":"one","windows":[{"window":"Current week (all models)","used_percent":0},{"window":"Current week (Fable)","used_percent":100}]}]`, "available", 100},
		{`[{"profile":"one","windows":[{"window":"Current session","used_percent":100}]}]`, "limited", 0},
		{`[{"profile":"one","windows":[{"window":"Current session","used_percent":1}]}]`, "unknown", -1},
		{`[{"profile":"one","windows":[{"window":"Current week"}]}]`, "unknown", -1},
		{`[{"profile":"one","error":"verify saved subscription: claude is signed out"}]`, "signed_out", -1},
		{`[{"profile":"another","windows":[{"window":"Current week","used_percent":22}]}]`, "unknown", -1},
	} {
		got := capacityFromReport("claude-code", "one", []byte(tc.data), time.Now())
		require.Equal(t, tc.state, got.State)
		if tc.want < 0 {
			require.Nil(t, got.RemainingPercent)
		} else {
			require.Equal(t, tc.want, *got.RemainingPercent)
		}
	}
}
