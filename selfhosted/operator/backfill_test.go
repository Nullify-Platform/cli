package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	backfillCron      = `{"items":[{"metadata":{"name":"nullify-backfill","labels":{"nullify.io/backfill-key":"new"},"annotations":{"nullify.io/backfill-completed":"old"}}}]}`
	suspendedCron     = `{"items":[{"metadata":{"name":"nullify-backfill","labels":{"nullify.io/backfill-key":"new"}},"spec":{"suspend":true}}]}`
	completeCron      = `{"items":[{"metadata":{"name":"nullify-backfill","labels":{"nullify.io/backfill-key":"new"},"annotations":{"nullify.io/backfill-completed":"new"}},"spec":{"suspend":true}}]}`
	runningBackfill   = `{"items":[{"metadata":{"name":"b2","creationTimestamp":"2026-12-17T03:10:00Z"},"status":{"active":1}}]}`
	completeBackfill  = `{"items":[{"metadata":{"name":"b1","creationTimestamp":"2026-12-17T03:00:00Z"},"status":{"conditions":[{"type":"Failed","status":"True"}]}},{"metadata":{"name":"b2","creationTimestamp":"2026-12-17T03:10:00Z"},"status":{"conditions":[{"type":"Complete","status":"True"}]}}]}`
	failedBackfill    = `{"items":[{"metadata":{"name":"b1","creationTimestamp":"2026-12-17T03:00:00Z"},"status":{"conditions":[{"type":"Complete","status":"True"}]}},{"metadata":{"name":"b2","creationTimestamp":"2026-12-17T03:10:00Z"},"status":{"conditions":[{"type":"Failed","status":"True"}]}}]}`
	retriedBackfill   = `{"items":[{"metadata":{"name":"b2","creationTimestamp":"2026-12-17T03:10:00Z"},"status":{"conditions":[{"type":"Failed","status":"True"}]}},{"metadata":{"name":"b3","creationTimestamp":"2026-12-17T03:20:00Z"},"status":{"active":1}}]}`
	failedBackfillPod = `{"items":[{"metadata":{"name":"p","labels":{"batch.kubernetes.io/job-name":"b2"}},"status":{"phase":"Failed","containerStatuses":[{"name":"tenant","state":{"terminated":{"exitCode":1,"message":"page 3\nerror: permission denied"}}}]}}]}`
)

func backfillResponses(cronJobs, jobs string) []response {
	return []response{
		{match: "kubectl*get cronjobs --selector *component=backfill*", out: cronJobs},
		{match: "kubectl*get jobs --selector *component=backfill*", out: jobs},
		{match: "kubectl*get pods*", out: failedBackfillPod},
		{match: "kubectl*"},
	}
}

func TestCheckBackfill(t *testing.T) {
	tests := []struct {
		name, cronJobs, jobs string
		health, upgrade      string
		detail               string
	}{
		{name: "a release without a backfill", cronJobs: noItems},
		{name: "complete", cronJobs: completeCron, jobs: failedBackfill, health: statusPass, detail: "complete"},
		{name: "a run that ended before the rows did", jobs: completeBackfill, health: statusWarn, detail: "backfill drained; awaiting confirmation run (last Job b2 completed)"},
		{name: "no run at all", jobs: noItems, health: statusWarn, detail: "waiting to start"},
		{name: "suspended by a person", cronJobs: suspendedCron, jobs: noItems, health: statusWarn, detail: "not finished, and CronJob nullify-backfill is suspended"},
		{name: "running", jobs: runningBackfill, health: statusWarn, upgrade: statusFail, detail: "Job b2 runs"},
		{name: "failed", jobs: failedBackfill, health: statusFail, upgrade: statusWarn, detail: "Job b2 failed: tenant ended with exit code 1: error: permission denied"},
		{name: "running after a failed run", jobs: retriedBackfill, health: statusWarn, upgrade: statusFail, detail: "Job b3 runs; the run before it: Job b2 failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, backfillResponses(firstNonEmpty(tt.cronJobs, backfillCron), tt.jobs))
			health, upgrade, status := &report{out: new(strings.Builder)}, &report{out: new(strings.Builder)}, &report{out: new(strings.Builder)}

			checkBackfill(t.Context(), testKube(), health)
			checkBackfillFinished(t.Context(), testKube(), upgrade)
			warnBackfill(t.Context(), testKube(), status)

			require.NoError(t, status.result())
			if tt.health == "" {
				require.Empty(t, health.results)
			} else {
				require.Equal(t, tt.health, health.results[0].status)
				require.Contains(t, health.results[0].detail, tt.detail)
			}
			if tt.upgrade == "" {
				require.Empty(t, upgrade.results)
			} else {
				require.Equal(t, tt.upgrade, upgrade.results[0].status)
			}
		})
	}
}

func TestAFailedBackfillDoesNotRollBackAnUpgrade(t *testing.T) {
	u := &upgradeRun{}

	require.NoError(t, u.recordHealth(&report{results: []checkResult{{check: backfillCheck, status: statusFail}}}))
	require.Equal(t, []string{backfillCheck}, u.open)
}

func TestStartBackfill(t *testing.T) {
	tests := []struct {
		name, cronJobs, jobs string
		apply, started       bool
		wantErr              error
		wantOut              string
	}{
		{name: "a run starts after a failure", jobs: failedBackfill, apply: true, started: true, wantOut: "started Job nullify-backfill-now-"},
		{name: "a preview starts nothing", jobs: failedBackfill, wantOut: "dry run: "},
		{name: "a running backfill stays", jobs: runningBackfill, apply: true, wantOut: "Nothing to start"},
		{name: "a release without a backfill", cronJobs: noItems, apply: true, wantErr: ErrMigrationUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, backfillResponses(firstNonEmpty(tt.cronJobs, backfillCron), tt.jobs))
			var out strings.Builder
			k := testKube()
			k.stdout = &out

			_, err := startBackfill(t.Context(), k, tt.apply)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, out.String(), tt.wantOut)
			logged := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.started, strings.Contains(logged, "create job nullify-backfill-now-"))
			require.Equal(t, tt.started, strings.Contains(logged, "--from=cronjob/nullify-backfill"))
		})
	}
}

func TestACompleteBackfillRunsAgain(t *testing.T) {
	t.Run("after a restore", func(t *testing.T) {
		calls := fakeTools(t, []response{{match: "kubectl*get cronjobs*", out: completeCron}})

		require.NoError(t, reopenBackfill(t.Context(), testKube()))

		require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), `{"annotations":{"nullify.io/backfill-completed":null,"`+suspendAnnotation+`":"false"}},"spec":{}}`)
	})
	t.Run("a release without a backfill", func(t *testing.T) {
		calls := fakeTools(t, []response{{match: "kubectl*get cronjobs*", out: noItems}})

		require.NoError(t, reopenBackfill(t.Context(), testKube()))

		require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "patch")
	})
}
