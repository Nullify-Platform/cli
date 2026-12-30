// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSubscriptionCapacity(t *testing.T) {
	now := time.Unix(2000, 0)
	item := SubscriptionCapacity{AgentBackend: "claude-code", Profile: "alice", State: "available", RemainingPercent: new(20), CheckedAt: now.Unix()}
	for _, tt := range []struct {
		age  time.Duration
		want bool
	}{
		{-31 * time.Second, false}, {-30 * time.Second, true}, {-time.Second, true}, {0, true}, {10*time.Minute - time.Second, true}, {10 * time.Minute, false},
	} {
		t.Run(tt.age.String(), func(t *testing.T) { require.Equal(t, tt.want, item.Available(now.Add(tt.age))) })
	}
	item.State = "limited"
	item.RemainingPercent = new(0)
	require.False(t, item.Available(now))
}

func TestHeartbeatFiltersSubscriptionCapacity(t *testing.T) {
	valid := SubscriptionCapacity{AgentBackend: "claude-code", Profile: "work", State: "available", RemainingPercent: new(20), CheckedAt: 2000}
	other := valid
	other.AgentBackend = "codex"
	limited := other
	limited.State = "limited"
	limited.RemainingPercent = new(0)
	unknown := SubscriptionCapacity{AgentBackend: "codex", Profile: "other", State: "unknown", CheckedAt: 2000}
	signedOut := unknown
	signedOut.State = "signed_out"
	signedOut.Profile = "signed-out"
	for _, tt := range []struct {
		name       string
		rows, want []SubscriptionCapacity
	}{
		{"same alias across providers", []SubscriptionCapacity{valid, other}, []SubscriptionCapacity{valid, other}},
		{"duplicate", []SubscriptionCapacity{other, valid, other}, []SubscriptionCapacity{valid}},
		{"conflict", []SubscriptionCapacity{other, limited, valid}, []SubscriptionCapacity{valid}},
		{"limited and unverified", []SubscriptionCapacity{limited, unknown, signedOut}, []SubscriptionCapacity{limited, unknown, signedOut}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hb := Heartbeat{Subscriptions: tt.rows}
			require.NoError(t, hb.Validate())
			require.Equal(t, tt.want, hb.ValidSubscriptions())
		})
	}
	for _, tt := range []struct {
		field  string
		change func(*SubscriptionCapacity)
	}{
		{"backend", func(s *SubscriptionCapacity) { s.AgentBackend = "new" }},
		{"missing time", func(s *SubscriptionCapacity) { s.CheckedAt = 0 }},
		{"future state", func(s *SubscriptionCapacity) { s.State = "future" }},
		{"missing capacity", func(s *SubscriptionCapacity) { s.RemainingPercent = nil }},
		{"empty capacity", func(s *SubscriptionCapacity) { s.RemainingPercent = new(0) }},
		{"excess capacity", func(s *SubscriptionCapacity) { s.RemainingPercent = new(101) }},
		{"limited with capacity", func(s *SubscriptionCapacity) { s.State = "limited" }},
		{"unknown with capacity", func(s *SubscriptionCapacity) { s.State = "unknown" }},
	} {
		t.Run(tt.field, func(t *testing.T) {
			bad := other
			tt.change(&bad)
			hb := Heartbeat{Subscriptions: []SubscriptionCapacity{bad, valid}}
			require.NoError(t, hb.Validate())
			require.Equal(t, []SubscriptionCapacity{valid}, hb.ValidSubscriptions())
		})
	}
	for _, name := range []string{"", "auto", "a@b.com", "default", "../other"} {
		bad := valid
		bad.Profile = name
		require.Empty(t, (Heartbeat{Subscriptions: []SubscriptionCapacity{bad}}).ValidSubscriptions())
	}

	var hb Heartbeat
	for i := range 33 {
		row := valid
		row.Profile = "p" + strconv.Itoa(i)
		hb.Subscriptions = append(hb.Subscriptions, row)
	}
	require.NoError(t, hb.Validate())
	require.Equal(t, hb.Subscriptions[:32], hb.ValidSubscriptions())
}

func TestHeartbeatIncompatibleSubscriptionFields(t *testing.T) {
	var hb Heartbeat
	require.NoError(t, json.Unmarshal([]byte(`{"subscriptions":[{"agentBackend":"codex","profile":"one","state":"available","remainingPercent":"full","checkedAt":2000},{"agentBackend":"codex","profile":"two","state":"unknown","checkedAt":2000}],"sessions":[{"sessionId":"s","status":"running"}]}`), &hb))
	require.NoError(t, hb.Validate())
	require.Equal(t, []HeartbeatSession{{SessionID: "s", Status: "running"}}, hb.Sessions)
	require.Equal(t, []SubscriptionCapacity{{AgentBackend: "codex", Profile: "two", State: "unknown", CheckedAt: 2000}}, hb.ValidSubscriptions())
	hb.Sessions[0].Status = ""
	require.Error(t, hb.Validate())
}

func TestHeartbeatIncompatibleSubscriptionList(t *testing.T) {
	var hb Heartbeat
	require.NoError(t, json.Unmarshal([]byte(`{"subscriptions":{},"sessions":[{"sessionId":"s","status":"running"}]}`), &hb))
	require.NoError(t, hb.Validate())
	require.Equal(t, []HeartbeatSession{{SessionID: "s", Status: "running"}}, hb.Sessions)
	require.Empty(t, hb.ValidSubscriptions())
}
