package operator

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStartWatch(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	lasting := podBlock{reason: "no such Secret", lasting: true}
	passing := podBlock{reason: "no node"}
	for _, tt := range []struct {
		name    string
		first   podBlock
		second  podBlock
		after   time.Duration
		wantErr error
		want    string
	}{
		{name: "a Pod that starts", after: time.Hour},
		{name: "a block that a person must end", first: lasting, second: lasting, after: lastingLimit, wantErr: ErrPodBlocked,
			want: "nullify selfhosted: Pod api-0 does not start yet: no such Secret. The wait ends in 45s if this stays\n"},
		{name: "a node can still come", first: passing, second: passing, after: lastingLimit,
			want: "nullify selfhosted: Pod api-0 does not start yet: no node. The wait ends in 10m0s if this stays\n"},
		{name: "no node came", first: passing, second: passing, after: blockLimit, wantErr: ErrPodBlocked,
			want: "nullify selfhosted: Pod api-0 does not start yet: no node. The wait ends in 10m0s if this stays\n"},
		{name: "a block that ended", first: lasting, after: time.Hour,
			want: "nullify selfhosted: Pod api-0 does not start yet: no such Secret. The wait ends in 45s if this stays\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			w := newStartWatch(&out, lastingLimit)

			require.NoError(t, w.look(map[string]podBlock{"api-0": tt.first}, start))
			err := w.look(map[string]podBlock{"api-0": tt.second}, start.Add(tt.after))

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, out.String())
		})
	}
}

// TestWaitJobEndsWhenThePodCannotStart waits for a Job whose Pod mounts a key
// that does not exist, as after an install without its object store.
func TestWaitJobEndsWhenThePodCannotStart(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl*get job *", out: `{"status":{"active":1}}`},
		{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"nullify-migrate-1"},"status":{"phase":"Pending"}}]}`},
		{match: "kubectl*get events*", out: `{"items":[{"reason":"FailedMount","message":"references non-existent secret key: api.access-key-id"}]}`},
	})
	synctest.Test(t, func(t *testing.T) {
		var stderr bytes.Buffer
		k := testKube()
		k.stderr = &stderr
		started := time.Now()

		err := waitJob(t.Context(), k, "nullify-migrate", 10*time.Minute)

		require.ErrorIs(t, err, ErrPodBlocked)
		require.ErrorContains(t, err, "references non-existent secret key: api.access-key-id")
		require.Less(t, time.Since(started), 2*time.Minute)
		require.Contains(t, stderr.String(), "waiting for Job nullify-migrate (up to 10m0s)")
	})
}
