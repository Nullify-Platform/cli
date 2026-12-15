package operator

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const jobsManifest = `---
apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-vulndb-refresh-4d135be506
  labels: {app.kubernetes.io/component: vulndb-refresh}
---
apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-blob-init
  labels: {app.kubernetes.io/component: blob}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
`

func TestReleaseJobsSkipsTheVulnDataImport(t *testing.T) {
	jobs, err := releaseJobs([]byte(jobsManifest))
	require.NoError(t, err)
	require.Equal(t, []string{"nullify-blob-init"}, jobs)
}

func TestHelmWaitDoesNotWaitForTheVulnDataImport(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: jobsManifest},
		{match: "helm *"},
		{match: "kubectl * get job nullify-blob-init --ignore-not-found --output=name", out: "job.batch/nullify-blob-init\n"},
		{match: "kubectl * get job nullify-blob-init -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.NoError(t, k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz"))

	logged := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, logged, "upgrade nullify chart.tgz --wait --timeout 45m")
	require.NotContains(t, logged, "--wait-for-jobs")
	require.Contains(t, logged, "get job nullify-blob-init")
	require.NotContains(t, logged, "get job nullify-vulndb-refresh")
}

func TestHelmWaitFailsOnAFailedJob(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: jobsManifest},
		{match: "helm *"},
		{match: "kubectl * get job nullify-blob-init --ignore-not-found --output=name", out: "job.batch/nullify-blob-init\n"},
		{match: "kubectl * get job nullify-blob-init -o json", out: `{"status":{"conditions":[{"type":"Failed","status":"True"}]}}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	err := k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz")
	require.ErrorIs(t, err, ErrCommand)
	require.ErrorContains(t, err, "Job nullify-blob-init failed")
}

func TestHelmWaitSkipsAJobThatItsTTLRemoved(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: jobsManifest},
		{match: "helm *"},
		{match: "kubectl * get job nullify-blob-init --ignore-not-found --output=name", out: ""},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.NoError(t, k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz"))
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "get job nullify-blob-init -o json")
}

func TestVulnDataResult(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 25, 0, 0, time.UTC)
	got := vulnDataResult(decodeJSON[podList](t, hintPods), now)
	require.Equal(t, statusWarn, got.status)
	require.Contains(t, got.detail, "importing: [osv-advisories] for 25m0s")

	scheduled := `{"items":[{"metadata":{"name":"nullify-vulndb-nvd-1","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-nvd-29956100"}},"status":{"phase":"Running","containerStatuses":[{"name":"nvd","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}]}`
	require.Equal(t, statusPass, vulnDataResult(decodeJSON[podList](t, scheduled), now).status)

	first := `{"items":[{"metadata":{"name":"nullify-vulndb-first-import-1","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-first-import-29956100"}},"status":{"phase":"Running","containerStatuses":[{"name":"nvd","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}]}`
	require.Contains(t, vulnDataResult(decodeJSON[podList](t, first), now).detail, "importing: [nvd] for 25m0s")
}
