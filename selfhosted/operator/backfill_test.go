package operator

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	runningBackfill   = `{"items":[{"metadata":{"name":"nullify-backfill-1a2b","labels":{"app.kubernetes.io/component":"backfill"}},"status":{"active":1}}]}`
	suspendedBackfill = `{"items":[{"metadata":{"name":"nullify-backfill-1a2b","labels":{"app.kubernetes.io/component":"backfill"}},"spec":{"suspend":true},"status":{}}]}`
	completeBackfill  = `{"items":[{"metadata":{"name":"nullify-backfill-1a2b"},"status":{"conditions":[{"type":"Complete","status":"True"}]}}]}`
	failedBackfill    = `{"items":[{"metadata":{"name":"nullify-backfill-1a2b"},"status":{"conditions":[{"type":"Failed","status":"True"}]}}]}`
	failedBackfillPod = `{"items":[{"metadata":{"name":"p","labels":{"batch.kubernetes.io/job-name":"nullify-backfill-1a2b"}},"status":{"phase":"Failed","containerStatuses":[{"name":"tenant","state":{"terminated":{"exitCode":1,"message":"page 3\nerror: permission denied"}}}]}}]}`
)

func TestCheckBackfill(t *testing.T) {
	tests := []struct {
		name, jobs    string
		status        string
		upgradeStatus string
		detail        string
	}{
		{name: "no Job", jobs: `{"items":[]}`},
		{name: "complete", jobs: completeBackfill, status: statusPass, detail: "complete"},
		{name: "running", jobs: runningBackfill, status: statusWarn, upgradeStatus: statusFail, detail: "Job nullify-backfill-1a2b runs"},
		{name: "failed", jobs: failedBackfill, status: statusFail, upgradeStatus: statusFail, detail: "Job nullify-backfill-1a2b failed: tenant ended with exit code 1: error: permission denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get jobs --selector *component=backfill*", out: tt.jobs},
				{match: "kubectl * get pods *", out: failedBackfillPod},
			})
			health, upgrade := &report{out: new(strings.Builder)}, &report{out: new(strings.Builder)}

			checkBackfill(t.Context(), testKube(), health)
			checkBackfillFinished(t.Context(), testKube(), upgrade)

			if tt.status == "" {
				require.Empty(t, health.results)
			} else {
				require.Equal(t, tt.status, health.results[0].status)
				require.Contains(t, health.results[0].detail, tt.detail)
			}
			if tt.upgradeStatus == "" {
				require.Empty(t, upgrade.results)
			} else {
				require.Equal(t, tt.upgradeStatus, upgrade.results[0].status)
			}
		})
	}
}

func TestAFailedBackfillDoesNotRollBackAnUpgrade(t *testing.T) {
	u := &upgradeRun{}

	require.NoError(t, u.recordHealth(&report{results: []checkResult{{check: backfillCheck, status: statusFail}}}))
	require.Equal(t, []string{backfillCheck}, u.open)
}

func TestSetBackfillsSuspended(t *testing.T) {
	tests := []struct {
		name, jobs string
		suspended  bool
		want       string
	}{
		{name: "stop a running Job", jobs: runningBackfill, suspended: true, want: `"suspend":true`},
		{name: "continue a stopped Job", jobs: suspendedBackfill, want: `"suspend":false`},
		{name: "a complete Job stays", jobs: completeBackfill, suspended: true},
		{name: "a stopped Job stays stopped", jobs: suspendedBackfill, suspended: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl * get jobs *", out: tt.jobs}})

			require.NoError(t, setBackfillsSuspended(t.Context(), testKube(), tt.suspended))

			got := strings.Join(loggedCalls(t, calls), "\n")
			if tt.want == "" {
				require.NotContains(t, got, "patch")
				return
			}
			require.Contains(t, got, "patch job/nullify-backfill-1a2b")
			require.Contains(t, got, tt.want)
		})
	}
}
