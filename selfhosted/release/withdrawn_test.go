package release

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func withdrawnIndex(day time.Time) *Index {
	withdrawn := entry("1.4.0", []byte("c"))
	withdrawn.Withdrawn = "it loses scans"
	return testIndex(day, entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b")), withdrawn)
}

func TestWithdrawnRelease(t *testing.T) {
	index, err := ParseIndex(mustJSON(t, withdrawnIndex(time.Now())))
	require.NoError(t, err)

	latest, ok := index.Latest()
	require.True(t, ok)
	require.Equal(t, "1.3.0", latest.Version)
	require.NoError(t, index.CheckNotWithdrawn("1.3.0"))
	require.NoError(t, index.CheckNotWithdrawn("9.9.9"))
	require.ErrorIs(t, index.CheckNotWithdrawn("1.4.0"), ErrWithdrawn)
	require.ErrorContains(t, index.CheckNotWithdrawn("1.4.0"), "it loses scans")

	require.Len(t, index.Between("1.2.0", "1.5.0"), 1, "a withdrawn release is no step")
	require.Len(t, index.Between("1.2.0", "1.4.0"), 2, "the release that an install runs or resumes stays")

	filtered := index.Filter([]string{"1.2.0"})
	require.Len(t, filtered.Releases, 2, "the licence index keeps the reason of a withdrawn release")
	latest, _ = filtered.Latest()
	require.Equal(t, "1.2.0", latest.Version)
}

func TestOnlyWithdrawnReleases(t *testing.T) {
	withdrawn := entry("1.4.0", []byte("c"))
	withdrawn.Withdrawn = "it loses scans"

	_, ok := testIndex(time.Now(), withdrawn).Latest()

	require.False(t, ok)
}

// TestWithdrawalIsNoReplay checks that an index which withdraws the newest
// release replaces the cached index, and that an index without that release
// stays a replay.
func TestWithdrawalIsNoReplay(t *testing.T) {
	day := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	published := testIndex(day, entry("1.2.0", []byte("a")), entry("1.3.0", []byte("b")), entry("1.4.0", []byte("c")))

	require.NoError(t, CheckNotOlder(published, withdrawnIndex(day.Add(time.Hour))))
	require.ErrorIs(t, CheckNotOlder(withdrawnIndex(day), testIndex(day.Add(time.Hour), entry("1.3.0", []byte("b")))), ErrIndexReplayed)
}
