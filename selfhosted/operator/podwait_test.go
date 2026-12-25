package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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
		given   time.Duration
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
		{name: "a longer wait of the operator", first: passing, second: passing, after: blockLimit, given: 45 * time.Minute,
			want: "nullify selfhosted: Pod api-0 does not start yet: no node. The wait ends in 45m0s if this stays\n"},
		{name: "a longer wait does not help a block that a person must end", first: lasting, second: lasting, after: lastingLimit, given: 45 * time.Minute, wantErr: ErrPodBlocked,
			want: "nullify selfhosted: Pod api-0 does not start yet: no such Secret. The wait ends in 45s if this stays\n"},
		{name: "a block that ended", first: lasting, after: time.Hour,
			want: "nullify selfhosted: Pod api-0 does not start yet: no such Secret. The wait ends in 45s if this stays\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			w := newStartWatch(&kube{blockLimit: tt.given}, &out, lastingLimit)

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
	setForTest(t, &pollInterval, 2*time.Second)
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

func TestBlockLimit(t *testing.T) {
	for _, tt := range []struct {
		name, flag, variable string
		want                 time.Duration
	}{
		{name: "no timeout", want: blockLimit},
		{name: "a longer flag", flag: "45m", want: 45 * time.Minute},
		{name: "a longer variable", variable: "1h", want: time.Hour},
		{name: "a shorter flag", flag: "1m", want: blockLimit},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("K8S_TIMEOUT", tt.variable)

			require.Equal(t, tt.want, (&settings{timeout: tt.flag}).blockLimit())
		})
	}
}

// TestABlockedJobDoesNotStartLater ends the wait for each Job that the CLI
// makes, whose Pod mounts a Secret that does not exist.
func TestABlockedJobDoesNotStartLater(t *testing.T) {
	setForTest(t, &pollInterval, 2*time.Second)
	for _, tt := range []struct {
		name     string
		run      func(context.Context, *kube) error
		exit     int
		wantText string
	}{
		{name: "backup", wantText: "so it does not start later", run: func(ctx context.Context, k *kube) error {
			return runBackupCronJob(ctx, k, &chartValues{}, 10*time.Minute)
		}},
		{name: "migration", wantText: "so it does not start later", run: func(ctx context.Context, k *kube) error {
			return runMigrationJob(ctx, k, &chartJob{name: "nullify-migrate", manifest: []byte("{}")}, io.Discard)
		}},
		{name: "restore", wantText: "so it does not start later", run: func(ctx context.Context, k *kube) error {
			return restoreStamp(ctx, k, &chartJob{name: "nullify-restore-1", manifest: []byte(`{"kind":"Job","metadata":{"name":"nullify-restore-1"},"spec":{"template":{"spec":{"containers":[{"name":"restore"}]}}}}`)}, "5m")
		}},
		{name: "object store users", wantText: "so it does not start later", run: func(ctx context.Context, k *kube) error {
			return rerunBucketJob(ctx, k, objectStoreValues("nullify-minio-users"))
		}},
		{name: "a Job that cannot be deleted", exit: 1, wantText: "still exists and starts when the cause ends: delete it with kubectl --context prod --namespace nullify delete job nullify-migrate", run: func(ctx context.Context, k *kube) error {
			return deleteBlockedJob(ctx, k, "nullify-migrate", ErrPodBlocked)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "helm*get manifest nullify", out: bucketManifest},
				{match: "kubectl*get jobs *", out: `{"items":[]}`},
				{match: "kubectl*get job *", out: `{"status":{"active":1}}`},
				{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"job-1"},"status":{"phase":"Pending"}}]}`},
				{match: "kubectl*get events*", out: `{"items":[{"reason":"FailedMount","message":"secret \"keys\" not found"}]}`},
				{match: "kubectl*delete job*", exit: tt.exit},
			})
			synctest.Test(t, func(t *testing.T) {
				err := tt.run(t.Context(), testKube())

				require.ErrorIs(t, err, ErrPodBlocked)
				require.ErrorContains(t, err, tt.wantText)
			})
			logged := loggedCalls(t, calls)
			require.Regexp(t, ` delete job \S+ --ignore-not-found --cascade=foreground$`, strings.Join(logged, "\n"))
		})
	}
}

// TestARefusedPodEndsTheWait starts the status Job of an upgrade whose Pod the
// cluster refuses.
func TestARefusedPodEndsTheWait(t *testing.T) {
	setForTest(t, &pollInterval, 2*time.Second)
	const (
		running = `{"metadata":{"uid":"uid-1"},"status":{"active":0}}`
		class   = `pods "nullify-migrate-" is forbidden: no PriorityClass with name nullify.nullify.platform was found`
		quota   = `pods "nullify-migrate-" is forbidden: exceeded quota: pods`
	)
	for _, tt := range []struct {
		name, message string
		before        time.Duration
		after         time.Duration
		want          error
		logs          bool
	}{
		{name: "a missing PriorityClass", message: class, before: 10 * time.Second, want: ErrPodRefused},
		{name: "a policy", message: `admission webhook "policy.example" denied the request: no`, before: 10 * time.Second, want: ErrPodRefused},
		{name: "a quota can get free", message: quota, after: 9 * time.Minute, before: 11 * time.Minute, want: ErrPodBlocked, logs: true},
		{name: "a registry can answer a policy", message: `admission webhook "policy.example" denied the request: registry: i/o timeout`, after: 9 * time.Minute, before: 11 * time.Minute, want: ErrPodBlocked, logs: true},
		{name: "a webhook can start", message: `failed calling webhook "policy.example": connection refused`, after: 9 * time.Minute, before: 11 * time.Minute, want: ErrPodBlocked, logs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			events, err := json.Marshal(map[string]any{"items": []any{map[string]any{"message": "Error creating: " + tt.message}}})
			require.NoError(t, err)
			calls := fakeTools(t, []response{
				{match: "kubectl*get jobs *", out: `{"items":[]}`},
				{match: "kubectl*get job *", out: running},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*get events*involvedObject.uid=uid-1,*", out: string(events)},
			})
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()

				err := runMigrationJob(t.Context(), testKube(), &chartJob{name: "nullify-migrate", manifest: []byte("{}")}, io.Discard)

				require.ErrorIs(t, err, tt.want)
				require.ErrorContains(t, err, tt.message)
				require.Greater(t, time.Since(started), tt.after)
				require.Less(t, time.Since(started), tt.before)
			})
			require.Equal(t, tt.logs, strings.Contains(strings.Join(loggedCalls(t, calls), "\n"), " logs "), "a refused Pod has no log")
		})
	}
}

// TestAFailedJobNamesWhatHeldItsPod fails the Job after a look that found it
// blocked. Only at the deadline of the Job is that still the cause: a Pod that
// started since then and failed has the cause in its logs.
func TestAFailedJobNamesWhatHeldItsPod(t *testing.T) {
	setForTest(t, &pollInterval, 2*time.Second)
	for _, tt := range []struct {
		name, reason string
		blocked      bool
	}{
		{name: "at its own deadline", reason: "DeadlineExceeded", blocked: true},
		{name: "after its Pod ran", reason: "BackoffLimitExceeded"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get job *", out: `{"status":{"active":0}}`},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*get events*", out: `{"items":[{"message":"exceeded quota: pods"}]}`},
			})
			synctest.Test(t, func(t *testing.T) {
				go func() {
					time.Sleep(time.Minute)
					_ = os.WriteFile(filepath.Join(filepath.Dir(calls), "out.0"), []byte(`{"status":{"conditions":[{"type":"Failed","status":"True","reason":"`+tt.reason+`"}]}}`), 0o600)
				}()

				err := waitJob(t.Context(), testKube(), "nullify-migrate", time.Hour)

				require.ErrorIs(t, err, ErrCommand)
				require.Equal(t, tt.blocked, errors.Is(err, ErrPodBlocked))
				require.Equal(t, tt.blocked, strings.Contains(err.Error(), "exceeded quota: pods"))
			})
		})
	}
}
