package operator

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	require.Equal(t, []waitTarget{{ref: "job/nullify-blob-init"}}, jobs)
}

func TestReleaseJobsSkipsTemporalNamespaceWhenTemporalFrontendIsStopped(t *testing.T) {
	manifestWithReplicas := func(replicas string) []byte {
		return []byte(`---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-temporal-frontend
  labels: {app.kubernetes.io/component: temporal-frontend}
spec:
` + replicas + `---
apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-temporal-namespace-1234567890ab
  labels: {app.kubernetes.io/component: temporal-namespace}
---
apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-blob-init
  labels: {app.kubernetes.io/component: blob}
`)
	}

	stopped, err := releaseJobs(manifestWithReplicas("  replicas: 0\n"))
	require.NoError(t, err)
	require.Equal(t, []waitTarget{{ref: "job/nullify-blob-init"}}, stopped)

	running, err := releaseJobs(manifestWithReplicas("  replicas: 1\n"))
	require.NoError(t, err)
	require.Equal(t, []waitTarget{
		{ref: "job/nullify-blob-init"},
		{ref: "job/nullify-temporal-namespace-1234567890ab"},
	}, running)

	defaulted, err := releaseJobs(manifestWithReplicas(""))
	require.NoError(t, err)
	require.Equal(t, []waitTarget{
		{ref: "job/nullify-blob-init"},
		{ref: "job/nullify-temporal-namespace-1234567890ab"},
	}, defaulted)

	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: string(manifestWithReplicas("  replicas: 0\n"))},
		{match: "helm *"},
		{match: "kubectl * get job nullify-blob-init --ignore-not-found --output=name", out: "job.batch/nullify-blob-init\n"},
		{match: "kubectl * get job nullify-blob-init -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	require.NoError(t, k.helmWait(t.Context(), "45m", "install", "nullify", "chart.tgz"))
	logged := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, logged, "get job nullify-blob-init")
	require.NotContains(t, logged, "nullify-temporal-namespace")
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
	require.Contains(t, logged, "upgrade nullify chart.tgz --timeout 45m")
	require.NotContains(t, logged, "--wait")
	require.Contains(t, logged, "rollout status deployment/nullify-api")
	require.Contains(t, logged, "get job nullify-blob-init")
	require.NotContains(t, logged, "get job nullify-vulndb-refresh")
}

const vulnDatabaseManifest = `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
  labels: {app.kubernetes.io/component: api}
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: nullify-postgresql
  labels: {app.kubernetes.io/component: postgresql}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-vuln-database
  labels: {app.kubernetes.io/component: vuln-database}
`

const (
	vulnDatabaseNotReady = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`
	vulnDatabaseReady    = `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1}}]}`
	firstImportPod       = `{"metadata":{"name":"nullify-vulndb-first-import-1-abc","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-first-import-29956100"}},"status":{"phase":"Running","containerStatuses":[{"name":"osv-advisories","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}`
	waitingVulnDBPod     = `{"metadata":{"name":"nullify-vuln-database-5d9c-x","labels":{"app.kubernetes.io/component":"vuln-database"}},"status":{"phase":"Running","containerStatuses":[{"name":"vuln-database","ready":false,"state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}`
	crashingVulnDBPod    = `{"metadata":{"name":"nullify-vuln-database-5d9c-x","labels":{"app.kubernetes.io/component":"vuln-database"}},"status":{"phase":"Running","containerStatuses":[{"name":"vuln-database","restartCount":5,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}`
)

func podsJSON(pods ...string) string {
	return `{"items":[` + strings.Join(pods, ",") + `]}`
}

func TestReleaseWorkloadsSetsVulnDatabaseApart(t *testing.T) {
	workloads, vulnDatabase, err := releaseWorkloads([]byte(vulnDatabaseManifest))
	require.NoError(t, err)
	require.Equal(t, []waitTarget{{ref: "deployment/nullify-api"}, {ref: "statefulset/nullify-postgresql"}}, workloads)
	require.Equal(t, waitTarget{ref: "deployment/nullify-vuln-database"}, vulnDatabase)
}

const twoNamespacesManifest = `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-api
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-sandbox-dns
  namespace: nullify-jobs
---
apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-jobs-init
  namespace: nullify-jobs
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nullify-vuln-database
  namespace: nullify-data
  labels: {app.kubernetes.io/component: vuln-database}
`

func TestHelmWaitReadsEachWorkloadInItsOwnNamespace(t *testing.T) {
	const jobStatus = "kubectl --namespace nullify-jobs get job nullify-jobs-init "
	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: twoNamespacesManifest},
		{match: "helm *"},
		{match: "kubectl --namespace nullify get jobs *,app.kubernetes.io/component in (migrate,temporal-schema,temporal-namespace) -o json", out: `{"items":[]}`},
		{match: "kubectl --namespace nullify rollout status deployment/nullify-api *"},
		{match: "kubectl --namespace nullify-jobs rollout status deployment/nullify-sandbox-dns *"},
		{match: jobStatus + "--ignore-not-found --output=name", out: "job.batch/nullify-jobs-init\n"},
		{match: jobStatus + "-o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: "kubectl --namespace nullify-data get deployment --field-selector metadata.name=nullify-vuln-database -o json", out: vulnDatabaseReady},
		{match: "*", exit: 1, stderr: "Error from server (NotFound)\n"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.NoError(t, k.helmWait(t.Context(), "45m", "rollback", "nullify", "3"))
	require.Contains(t, loggedCalls(t, calls), jobStatus+"-o json", "a Job outside the release namespace is not skipped")
}

// TestAWaitIgnoresAProgressDeadlineFromBeforeTheChange gives the wait a
// Deployment that kubectl reports as over its progress deadline at first.
func TestAWaitIgnoresAProgressDeadlineFromBeforeTheChange(t *testing.T) {
	const missed = `error: deployment "nullify-api" exceeded its progress deadline`
	const marked = `{"spec":{"progressDeadlineSeconds":600},"status":{"conditions":[{"type":"Available","status":"False"},` +
		`{"type":"Progressing","status":"False","reason":"ProgressDeadlineExceeded","lastUpdateTime":"MARKED"}]}}`
	helm := func(k *kube) error { return k.helmWait(t.Context(), "4s", "upgrade", "nullify", "chart.tgz") }
	start := func(k *kube) error { return resumeWorkloads(t.Context(), k, "4s") }
	tests := []struct {
		name   string
		change func(*kube) error
		// marked is the time of MARKED in the answer, from the start of the change.
		marked     time.Duration
		deployment response
		// then is what the next kubectl rollout status does.
		then     string
		wantErr  error
		wantText string
	}{
		{name: "marked before the change, ready later", change: helm, marked: -3 * time.Minute, deployment: response{out: marked}, then: "exit 0"},
		{name: "marked soon after the change, ready later", change: helm, marked: 8 * time.Minute, deployment: response{out: marked}, then: "exit 0"},
		{name: "the mark is gone again", change: helm, deployment: response{out: `{"spec":{"progressDeadlineSeconds":600},"status":{"conditions":[{"type":"Progressing","status":"True","reason":"ReplicaSetUpdated"}]}}`}, then: "exit 0"},
		{name: "marked before a stopped Deployment starts, ready later", change: start, marked: -3 * time.Minute, deployment: response{out: marked}, then: "exit 0"},
		{name: "marked before the change, never ready", change: helm, marked: -3 * time.Minute, deployment: response{out: marked}, then: ":", wantErr: ErrTimeout, wantText: missed},
		{name: "marked one deadline after the change", change: helm, marked: 601 * time.Second, deployment: response{out: marked}, then: "exit 0", wantErr: ErrCommand, wantText: missed},
		{name: "marked by the change, with a clock that is 30 seconds ahead", change: helm, marked: 570 * time.Second, deployment: response{out: marked}, then: "exit 0", wantErr: ErrCommand, wantText: missed},
		{name: "marked one deadline after the start", change: start, marked: 601 * time.Second, deployment: response{out: marked}, then: "exit 0", wantErr: ErrCommand, wantText: missed},
		{name: "the Deployment cannot be read", change: helm, deployment: response{exit: 1, stderr: "Error from server (Forbidden)"}, then: "exit 0", wantErr: ErrCommand, wantText: "Forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.deployment.match = "kubectl * get deployment nullify-api -o json"
			tt.deployment.out = strings.Replace(tt.deployment.out, "MARKED", time.Now().Add(tt.marked).UTC().Format(time.RFC3339), 1)
			calls := fakeTools(t, []response{
				{match: "helm * get manifest nullify", out: "kind: Deployment\nmetadata: {name: nullify-api}\n"},
				{match: "helm *"},
				{match: "kubectl * get deployments --selector *", out: `{"items":[{"metadata":{"name":"nullify-api","annotations":{"` + replicasAnnotation + `":"2"}},"spec":{"replicas":0}}]}`},
				{match: "kubectl * get cronjobs *", out: `{"items":[]}`},
				tt.deployment,
			})
			dir := filepath.Dir(calls)
			script := strings.Replace(fakeTool, "input=", `if [[ "$*" == *" rollout status "* ]]; then if [[ -e "$FAKE_DIR/asked" ]]; then `+tt.then+`; fi; touch "$FAKE_DIR/asked"; echo '`+missed+`' >&2; exit 1; fi`+"\ninput=", 1)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700))
			k := testKube()

			err := tt.change(k)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
		})
	}
}

func TestAMissingWorkloadNamesItsNamespace(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: twoNamespacesManifest},
		{match: "helm *"},
		{match: "kubectl --namespace nullify-jobs rollout status *", exit: 1, stderr: "Error from server (NotFound)\n"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.ErrorContains(t, k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz"), "start deployment/nullify-sandbox-dns of namespace nullify-jobs")
}

func TestHelmWaitEndsWhileTheFirstVulnDataImportRuns(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: vulnDatabaseManifest},
		{match: "helm *"},
		{match: "kubectl * get deployment --field-selector metadata.name=nullify-vuln-database -o json", out: vulnDatabaseNotReady},
		{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(firstImportPod, waitingVulnDBPod)},
		{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
	})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}

	require.NoError(t, k.helmWait(t.Context(), "45m", "upgrade", "--install", "nullify", "chart.tgz"))

	logged := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, logged, "upgrade --install nullify chart.tgz --timeout 45m")
	require.NotContains(t, logged, "--wait")
	require.Contains(t, logged, "rollout status deployment/nullify-api")
	require.Contains(t, logged, "rollout status statefulset/nullify-postgresql")
	require.NotContains(t, logged, "rollout status deployment/nullify-vuln-database")
	require.Contains(t, stderr.String(), "deployment/nullify-vuln-database is ready when the first vulnerability data import ends (importing osv-advisories for ")
	require.Contains(t, stderr.String(), "scans wait for the first vulnerability data import")
}

func TestHelmWaitReturnsWhenVulnDatabaseIsReady(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: vulnDatabaseManifest},
		{match: "helm *"},
		{match: "kubectl * get deployment --field-selector metadata.name=nullify-vuln-database -o json", out: vulnDatabaseReady},
	})
	var stderr bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}

	require.NoError(t, k.helmWait(t.Context(), "45m", "upgrade", "nullify", "chart.tgz"))
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "get pods")
	require.NotContains(t, stderr.String(), "first vulnerability data import ends")
}

func TestHelmWaitFailsWhenVulnDatabaseCrashesDuringTheImport(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * get manifest nullify", out: vulnDatabaseManifest},
		{match: "helm *"},
		{match: "kubectl * get deployment --field-selector metadata.name=nullify-vuln-database -o json", out: vulnDatabaseNotReady},
		{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(firstImportPod, crashingVulnDBPod)},
		{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	err := k.helmWait(t.Context(), "1s", "upgrade", "nullify", "chart.tgz")
	require.ErrorIs(t, err, ErrTimeout)
	require.ErrorContains(t, err, "deployment/nullify-vuln-database was not ready")
}

func holdOf(t *testing.T, pods string, now time.Time) (string, bool) {
	t.Helper()
	list := decodeJSON[podList](t, pods)
	return vulnDataHold(list, firstImportState(jobList{}, list, "nullify", now), now)
}

func TestVulnDataHold(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 57, 0, 0, time.UTC)

	progress, ok := holdOf(t, podsJSON(firstImportPod, waitingVulnDBPod), now)
	require.True(t, ok)
	require.Equal(t, "importing osv-advisories for 57m0s", progress)

	_, ok = holdOf(t, podsJSON(waitingVulnDBPod), now)
	require.False(t, ok, "no import runs")

	_, ok = holdOf(t, podsJSON(firstImportPod, crashingVulnDBPod), now)
	require.False(t, ok, "vuln-database crashes")
}

func TestCheckRolloutWarnsWhileTheFirstVulnDataImportRuns(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl * get deployment,statefulset,daemonset *", out: `{"items":[` +
			`{"kind":"Deployment","metadata":{"name":"nullify-api","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1}},` +
			`{"kind":"Deployment","metadata":{"name":"nullify-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`},
		{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(firstImportPod, waitingVulnDBPod)},
		{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
	})
	k := &kube{namespace: "nullify", release: "nullify"}
	r := &report{table: true}

	checkRollout(t.Context(), k, r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.Contains(t, r.results[0].detail, "1 Deployments, StatefulSets and DaemonSets rolled out; deployment/nullify-vuln-database is ready when the first vulnerability data import ends")
	require.Equal(t, vulnDataWaitNote, r.results[0].fix)
}

func TestCheckRolloutFailsOnVulnDatabaseWithoutAnImport(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl * get deployment,statefulset,daemonset *", out: vulnDatabaseNotReady},
		{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(waitingVulnDBPod)},
		{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
	})
	k := &kube{namespace: "nullify", release: "nullify"}
	r := &report{table: true}

	checkRollout(t.Context(), k, r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "deployment/nullify-vuln-database 0/1 ready")
}

func TestCheckWorkloadsWarnsWhileTheFirstVulnDataImportRuns(t *testing.T) {
	workloads := `{"items":[` +
		`{"kind":"Deployment","metadata":{"name":"nullify-api"},"spec":{"replicas":1},"status":{"readyReplicas":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1}},` +
		`{"kind":"Deployment","metadata":{"name":"nullify-vuln-database"},"spec":{"replicas":1},"status":{"readyReplicas":0}}]}`
	for _, tt := range []struct {
		name string
		pods string
		want string
	}{
		{"the import runs", podsJSON(firstImportPod, waitingVulnDBPod), statusWarn},
		{"no import runs", podsJSON(waitingVulnDBPod), statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get deployment,statefulset,daemonset *", out: workloads},
				{match: "kubectl * get pods --selector app.kubernetes.io/instance=nullify -o json", out: tt.pods},
				{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
			})
			k := &kube{namespace: "nullify", release: "nullify"}
			r := &report{table: true}

			checkRollout(t.Context(), k, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
			require.Contains(t, r.results[0].detail, "deployment/nullify-vuln-database")
		})
	}
}

func TestRunHelmTestFailsDuringTheImportWithoutARetry(t *testing.T) {
	const helm = "helm --namespace nullify test nullify --timeout 10m"
	calls := fakeTools(t, []response{
		{match: helm + " --filter *"},
		{match: helm, exit: 1, stderr: "FAILED http://nullify-vuln-database:8080/readyz\n"},
		{match: "kubectl * get pods *", out: podsJSON(firstImportPod, waitingVulnDBPod)},
		{match: "kubectl * get jobs -o json", out: `{"items":[]}`},
		{match: "kubectl * logs *"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	require.Error(t, runHelmTest(t.Context(), k, "10m"))
	for _, call := range loggedCalls(t, calls) {
		require.NotContains(t, call, "--filter")
		require.NotContains(t, call, "get pods")
	}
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

// TestHelmWaitAppliesInTheClient checks the flag for each version of helm.
func TestHelmWaitAppliesInTheClient(t *testing.T) {
	for _, tt := range []struct {
		name    string
		version string
		exit    int
		want    []string
		wantErr error
	}{
		{name: "helm 3 does not know the flag", version: "v3.19.4+g7cfb6e4", want: []string{"helm --namespace nullify rollback nullify 3 --timeout 1m"}},
		{name: "helm 4", version: "v4.0.0+g99cd196", want: []string{"helm --namespace nullify rollback nullify 3 --server-side=false --timeout 1m"}},
		{name: "a later helm", version: "v10.1.0", want: []string{"helm --namespace nullify rollback nullify 3 --server-side=false --timeout 1m"}},
		{name: "helm does not tell its version", exit: 1, want: []string{}, wantErr: ErrCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "helm version --short", out: tt.version, exit: tt.exit}, {match: "kubectl*get *", out: `{"items":[]}`}})
			k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard, stderr: io.Discard}

			require.ErrorIs(t, k.helmWait(t.Context(), "1m", "rollback", "nullify", "3"), tt.wantErr)

			require.Equal(t, tt.want, slices.DeleteFunc(loggedCalls(t, calls), func(call string) bool { return !strings.Contains(call, " rollback ") }))
		})
	}
}
