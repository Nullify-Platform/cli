package auth

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestProfileCacheLifecycle(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	got, ok, err := LoadCachedProfile("acme.nullify.ai", "1001")
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, got)

	fetched := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	require.NoError(t, SaveCachedProfile("api.acme.nullify.ai", "1001", CachedProfile{
		UserType:    UserTypeEngineeringLeader,
		LeadTeamIDs: []string{"t-1", "t-2"},
		Role:        "member",
		UserID:      "u-1",
		FetchedAt:   fetched,
	}))
	require.NoError(t, SaveCachedProfile("acme.nullify.ai", "2002", CachedProfile{
		UserType: UserTypeEmployee,
		Role:     "viewer",
		UserID:   "u-2",
	}))
	require.NoError(t, SaveCachedProfile("other.nullify.ai", "3003", CachedProfile{
		UserType: UserTypeSecurityLeader,
		UserID:   "u-3",
	}))

	// Host normalization matches "acme.nullify.ai" with "api.acme.nullify.ai".
	got, ok, err = LoadCachedProfile("acme.nullify.ai", "1001")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, UserTypeEngineeringLeader, got.UserType)
	require.Equal(t, []string{"t-1", "t-2"}, got.LeadTeamIDs)
	require.Equal(t, "member", got.Role)
	require.Equal(t, "u-1", got.UserID)
	require.Equal(t, fetched, got.FetchedAt)

	// Verify file permissions are private (0600).
	path := filepath.Join(os.Getenv("HOME"), ".nullify", "profile-cache.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// Clear single (host, orgID) preserves other entries.
	require.NoError(t, ClearCachedProfile("acme.nullify.ai", "1001"))
	_, ok, err = LoadCachedProfile("acme.nullify.ai", "1001")
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = LoadCachedProfile("acme.nullify.ai", "2002")
	require.NoError(t, err)
	require.True(t, ok)

	// Clear all entries for host leaves other hosts intact.
	require.NoError(t, ClearCachedProfile("acme.nullify.ai", ""))
	_, ok, err = LoadCachedProfile("acme.nullify.ai", "2002")
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = LoadCachedProfile("other.nullify.ai", "3003")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestLogoutClearsCachedProfile(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	require.NoError(t, SaveHostCredentials("acme.nullify.ai", HostCredentials{
		AccessToken: "tok",
		ExpiresAt:   time.Now().Add(time.Hour).Unix(),
	}))
	require.NoError(t, SaveCachedProfile("acme.nullify.ai", "1001", CachedProfile{
		UserType: UserTypeSecurityEngineer,
		UserID:   "u-1",
	}))
	require.NoError(t, SaveCachedProfile("other.nullify.ai", "2002", CachedProfile{
		UserType: UserTypeSoftwareEngineer,
		UserID:   "u-2",
	}))

	require.NoError(t, Logout("acme.nullify.ai"))

	_, ok, err := LoadCachedProfile("acme.nullify.ai", "1001")
	require.NoError(t, err)
	require.False(t, ok)

	_, ok, err = LoadCachedProfile("other.nullify.ai", "2002")
	require.NoError(t, err)
	require.True(t, ok)
}
