package cmd

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/auth"
)

func TestExpiryFields(t *testing.T) {
	tests := []struct {
		name string
		zone *time.Location
		unix int64
		want map[string]any
	}{
		{name: "utc", zone: time.UTC, unix: 1796891407,
			want: map[string]any{"expires_at": int64(1796891407), "expires": "2026-12-10T08:30:07Z"}},
		{name: "local time with an offset", zone: time.FixedZone("AEDT", 11*3600), unix: 1796891407,
			want: map[string]any{"expires_at": int64(1796891407), "expires": "2026-12-10T19:30:07+11:00"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := time.Local
			time.Local = tt.zone
			t.Cleanup(func() { time.Local = original })

			require.Equal(t, tt.want, expiryFields(tt.unix))
		})
	}
}

func TestWhoamiIncludesCallerProfileFromCacheAndServer(t *testing.T) {
	t.Run("uses cached profile", func(t *testing.T) {
		loginEnv(t)
		twoTestOrgs(t)
		require.NoError(t, auth.SelectOrg(testOrgB))
		require.NoError(t, auth.SaveCachedProfile("acme.nullify.ai", testOrgB.ID, auth.CachedProfile{
			UserType:    auth.UserTypeEngineeringLeader,
			LeadTeamIDs: []string{"t-pay"},
		}))

		whoamiCmd.SetContext(context.Background())
		out := captureStdout(t, func() { require.NoError(t, whoamiCmd.RunE(whoamiCmd, nil)) })
		var info map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &info), out)
		require.Equal(t, "engineering_leader", info["user_type"])
		require.Equal(t, []any{"t-pay"}, info["lead_team_ids"])
	})

	t.Run("fetches from server when cache is empty", func(t *testing.T) {
		loginEnv(t)
		twoTestOrgs(t)
		require.NoError(t, auth.SelectOrg(testOrgB))

		origFetch := fetchCallerAccess
		t.Cleanup(func() { fetchCallerAccess = origFetch })
		fetchCallerAccess = func(context.Context, *api.Client) (*api.CallerAccess, error) {
			return &api.CallerAccess{
				UserID:      "u-9",
				UserType:    auth.UserTypeSecurityLeader,
				LeadTeamIDs: []string{"t-sec"},
			}, nil
		}

		whoamiCmd.SetContext(context.Background())
		out := captureStdout(t, func() { require.NoError(t, whoamiCmd.RunE(whoamiCmd, nil)) })
		var info map[string]any
		require.NoError(t, json.Unmarshal([]byte(out), &info), out)
		require.Equal(t, "security_leader", info["user_type"])
		require.Equal(t, []any{"t-sec"}, info["lead_team_ids"])
	})
}
