package operator

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func importJob(run int, condition string) string {
	return fmt.Sprintf(`{"metadata":{"name":"nullify-vulndb-first-import-%d","creationTimestamp":"2026-12-16T0%d:00:00Z"},"status":{"conditions":[{"type":%q,"status":"True"}]}}`, run, run, condition)
}

const (
	failedImportPod = `{"metadata":{"name":"nullify-vulndb-first-import-3-x","creationTimestamp":"2026-12-16T03:00:00Z","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-first-import-3"}},"status":{"phase":"Failed",
		"initContainerStatuses":[{"name":"osv","state":{"terminated":{"exitCode":1,"message":"{\"level\":\"info\",\"msg\":\"start\"}\n{\"level\":\"error\",\"msg\":\"open database\",\"error\":\"AccessDenied: sts:AssumeRoleWithWebIdentity\"}"}}}]}}`
	pendingImportPod = `{"metadata":{"name":"nullify-vulndb-first-import-4-x","creationTimestamp":"2026-12-16T04:00:00Z","ownerReferences":[{"kind":"Job"}],"labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-first-import-4"}},"status":{"phase":"Pending",
		"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/1 nodes are available: 1 Insufficient memory."}]}}`
)

func TestFirstImportResult(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 25, 0, 0, time.UTC)
	const cause = "osv ended with exit code 1: open database: AccessDenied: sts:AssumeRoleWithWebIdentity"
	for _, tt := range []struct {
		name        string
		jobs, pods  []string
		status      string
		detail      string
		needsAction bool
	}{
		{name: "no run", status: statusPass, detail: "no import runs"},
		{name: "a run", pods: []string{firstImportPod}, status: statusWarn, detail: "importing osv-advisories for 25m0s; dependency"},
		{name: "one failed run", jobs: []string{importJob(3, "Failed")}, pods: []string{failedImportPod}, status: statusWarn, detail: "the last run failed: " + cause, needsAction: true},
		{name: "three failed runs", jobs: []string{importJob(1, "Failed"), importJob(3, "Failed"), importJob(2, "Failed")}, pods: []string{failedImportPod}, status: statusFail, detail: "the last 3 runs failed: " + cause, needsAction: true},
		{name: "a run after a failed run", jobs: []string{importJob(3, "Failed")}, pods: []string{failedImportPod, firstImportPod}, status: statusWarn, detail: "importing osv-advisories for 25m0s; the last run failed: " + cause},
		{name: "failed runs before a success", jobs: []string{importJob(1, "Failed"), importJob(2, "Failed"), importJob(3, "Complete")}, status: statusPass, detail: "no import runs"},
		{name: "a failed run without its Pod", jobs: []string{importJob(3, "Failed")}, status: statusWarn, detail: "the last run failed; dependency", needsAction: true},
		{name: "a Pod that no node accepts", pods: []string{pendingImportPod}, status: statusWarn, detail: "Pod Unschedulable: 0/1 nodes are available: 1 Insufficient memory.", needsAction: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			jobs := decodeJSON[jobList](t, `{"items":[`+strings.Join(tt.jobs, ",")+`]}`)
			pods := decodeJSON[podList](t, podsJSON(tt.pods...))

			got := firstImportState(jobs, pods, "nullify", now).result(now)

			require.Equal(t, tt.status, got.status)
			require.Contains(t, got.detail, tt.detail)
			require.Equal(t, tt.needsAction, got.needsAction)
		})
	}
}

func TestAFailedFirstImportDoesNotFailTheRollout(t *testing.T) {
	for _, pod := range []string{failedImportPod, pendingImportPod} {
		fakeTools(t, []response{
			{match: "kubectl * get deployment,statefulset,daemonset *", out: vulnDatabaseNotReady},
			{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(pod, waitingVulnDBPod)},
			{match: "kubectl * get jobs -o json", out: `{"items":[` + importJob(3, "Failed") + `]}`},
		})
		r := &report{table: true}

		checkRollout(t.Context(), testKube(), r)

		require.Len(t, r.results, 1)
		require.Equal(t, statusWarn, r.results[0].status)
		require.Contains(t, r.results[0].detail, "the last run failed")
	}
}

func TestAnUpgradeReportsAFailedFirstImportWithoutARollback(t *testing.T) {
	u := &upgradeRun{}

	err := u.recordHealth(&report{results: []checkResult{
		{check: "rollout", status: statusWarn},
		{check: vulnDataImportCheck, status: statusWarn, needsAction: true},
	}})

	require.NoError(t, err)
	require.Equal(t, []string{vulnDataImportCheck}, u.open)
}

func TestCheckFirstImportReportsFailedRuns(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl * get pods *", out: podsJSON(failedImportPod)},
		{match: "kubectl * get jobs *", out: `{"items":[` + importJob(3, "Failed") + `]}`},
	})
	r := &report{table: true}

	checkFirstImport(t.Context(), testKube(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.Contains(t, r.results[0].detail, "the last run failed")
}

func TestCheckFirstImportOmitsPendingSCAMessageWhenCoreDataIsFresh(t *testing.T) {
	truncatedJSONPod := `{"metadata":{"name":"nullify-vulndb-first-import-3-x","creationTimestamp":"2026-12-16T03:00:00Z","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-first-import-3"}},"status":{"phase":"Failed",
		"initContainerStatuses":[{"name":"nvd","state":{"terminated":{"exitCode":1,"message":"{\"level\":\"info\",\"msg\":\"start\",\"errors\":0}\n{\"level\":\"error\",\"msg\":\"download nvd\",\"error\":\"upstream 503\"}\n{\"level\":\"info\",\"msg\":\"partial"}}}]}}`
	fakeTools(t, []response{
		{match: "kubectl * get pods *", out: podsJSON(truncatedJSONPod)},
		{match: "kubectl * get jobs *", out: `{"items":[` + importJob(3, "Failed") + `]}`},
	})
	r := &report{table: true}
	r.pass("vulnerability data", "fresh: osv 10m")

	checkFirstImport(t.Context(), testKube(), r)

	require.Len(t, r.results, 2)
	got := r.results[1]
	require.Equal(t, statusWarn, got.status)
	require.Contains(t, got.detail, "nvd ended with exit code 1: download nvd: upstream 503")
	require.NotContains(t, got.detail, "dependency (SCA) findings start when the import ends")
}
