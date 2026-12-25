package operator

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const hintPods = `{"items":[
 {"metadata":{"name":"nullify-api-1","labels":{"app.kubernetes.io/component":"api"}},"status":{"phase":"Running",
  "containerStatuses":[{"name":"api","restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
 {"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"worker"}},"status":{"phase":"Running",
  "containerStatuses":[{"name":"worker","restartCount":1,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
 {"metadata":{"name":"nullify-dex-1","labels":{"app.kubernetes.io/component":"dex"}},"status":{"phase":"Running",
  "containerStatuses":[{"name":"dex","state":{"running":{"startedAt":"2026-12-14T10:00:00Z"}}}]}},
 {"metadata":{"name":"nullify-vulndb-refresh-1","labels":{"app.kubernetes.io/component":"vulndb-refresh","job-name":"nullify-vulndb-refresh-4d135be506"}},"status":{"phase":"Pending",
  "initContainerStatuses":[
   {"name":"ca-bundle","state":{"terminated":{"reason":"Completed"}}},
   {"name":"wait-for-schema","state":{"terminated":{"reason":"Completed"}}},
   {"name":"osv","state":{"terminated":{"reason":"Completed"}}},
   {"name":"osv-advisories","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}]}`

func TestCrashLoops(t *testing.T) {
	require.Equal(t, []crashingContainer{{pod: "nullify-api-1", container: "api", restarts: 4}}, crashLoops(decodeJSON[podList](t, hintPods)))
}

func TestVulnDataImport(t *testing.T) {
	state := firstImportState(jobList{}, decodeJSON[podList](t, hintPods), "nullify", time.Now())
	require.Equal(t, []string{"osv-advisories"}, state.sources)
	require.Equal(t, time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), state.started)
}

func TestLastError(t *testing.T) {
	tests := []struct {
		name string
		log  string
		want string
	}{
		{name: "JSON error line",
			log:  `{"level":"info","msg":"connected to database"}` + "\n" + `{"level":"fatal","msg":"start api","error":"NULLIFY_TENANT_GITHUB_INSTALLATION_ID is required"}` + "\n" + `{"level":"info","msg":"shutdown"}`,
			want: "start api: NULLIFY_TENANT_GITHUB_INSTALLATION_ID is required"},
		{name: "JSON message and err fields",
			log:  `{"level":"info","message":"starting"}` + "\n" + `{"level":"error","message":"refresh feed","err":"429 too many requests"}` + "\n" + `{"level":"info","message":"summary","errors":0}`,
			want: "refresh feed: 429 too many requests"},
		{name: "JSON error line before truncated trailing JSON",
			log:  `{"level":"info","msg":"start"}` + "\n" + `{"level":"error","msg":"import nvd","error":"dial tcp timeout"}` + "\n" + `{"level":"info","msg":"trun`,
			want: "import nvd: dial tcp timeout"},
		{name: "JSON info lines without error",
			log:  `{"level":"info","msg":"loaded feeds"}` + "\n" + `{"level":"info","msg":"trun`,
			want: "loaded feeds"},
		{name: "JSON error without msg",
			log:  `{"level":"error","error":"disk full"}`,
			want: "disk full"},
		{name: "plain panic", log: "starting\npanic: nil map\ngoroutine 1", want: "panic: nil map"},
		{name: "no error line", log: "starting\nlistening on :8080", want: "listening on :8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, lastError(tt.log))
		})
	}
}

func TestWatchRolloutShowsCrashAndImport(t *testing.T) {
	deployments := `{"items":[
 {"kind":"Deployment","metadata":{"name":"nullify-api","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}},
 {"kind":"Deployment","metadata":{"name":"nullify-vuln-database","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1}}]}`
	calls := fakeTools(t, []response{
		{match: "kubectl * get deployment,statefulset *", out: deployments},
		{match: "kubectl * get pods *", out: hintPods},
		{match: "kubectl * logs nullify-api-1 -c api --previous *", out: `{"level":"fatal","msg":"start api","error":"licence is for a different install"}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	var out lockedBuffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})

	go func() {
		defer close(done)
		watchRollout(ctx, k, &out, 10*time.Millisecond)
	}()

	// The third poll starts after the second one printed what it found.
	require.Eventually(t, func() bool {
		return strings.Count(strings.Join(loggedCalls(t, calls), "\n"), " get deployment,statefulset ") >= 3
	}, time.Minute, 10*time.Millisecond)
	cancel()
	<-done

	text := out.String()
	require.Equal(t, 1, strings.Count(text, "container api crashed"), text)
	require.Contains(t, text, "pod nullify-api-1: container api crashed 4 times: start api: licence is for a different install")
	require.Contains(t, text, "press Ctrl-C, fix the cause and run the same command again")
	require.Contains(t, text, "0 of 2 workloads ready: waiting for deployment/nullify-api 0/1 ready, 1 updated; deployment/nullify-vuln-database 0/1 ready, 1 updated (vuln-database is ready after the first vulnerability data import: osv-advisories, running for ")
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "nullify-worker-1")
}

func TestRolloutNotesSayWhyThereIsNoCause(t *testing.T) {
	for _, tt := range []struct {
		name string
		log  response
		want string
	}{
		{name: "no line", want: "container api crashed 4 times: the log is empty"},
		{name: "a failed read", log: response{exit: 1, stderr: "previous terminated container not found"}, want: "container api crashed 4 times: its log cannot be read: command failed: kubectl logs nullify-api-1: exit 1: previous terminated container not found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.log.match = "kubectl * logs nullify-api-1 -c api --previous *"
			fakeTools(t, []response{{match: "kubectl * get pods *", out: hintPods}, tt.log})
			var out bytes.Buffer

			rolloutNotes(t.Context(), &kube{namespace: "nullify", release: "nullify"}, &out, map[string]bool{}, time.Now())

			require.Contains(t, out.String(), tt.want)
		})
	}
}

func TestBusyReleaseError(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		deployed string
		want     string
	}{
		{name: "a helm command runs now", deployed: "2026-12-16T11:40:00Z", want: "another setup, upgrade or helm command is changing release nullify now. It has normally ended by 2026-12-16T14:00:00Z"},
		{name: "a stopped helm command", deployed: "2026-12-16T09:00:00Z", want: "revision 7 of release nullify is pending-upgrade since 2026-12-16T09:00:00Z, which a helm command that still runs or was killed leaves"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm * status nullify --output json", out: `{"version":7,"info":{"status":"pending-upgrade","last_deployed":"` + tt.deployed + `"}}`}})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			err := busyReleaseError(t.Context(), k, "45m", now)
			require.ErrorIs(t, err, ErrHelmPending)
			require.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestRolloutNotesCallTheTemporalSchemaWaitNormal(t *testing.T) {
	pods := `{"items":[
 {"metadata":{"name":"nullify-temporal-history-1","labels":{"app.kubernetes.io/component":"temporal-history"}},"status":{"phase":"Running",
  "containerStatuses":[{"name":"temporal","restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
 {"metadata":{"name":"nullify-temporal-matching-1","labels":{"app.kubernetes.io/component":"temporal-matching"}},"status":{"phase":"Running",
  "containerStatuses":[{"name":"temporal","restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`
	tests := []struct {
		name   string
		log    string
		normal int
		crash  int
	}{
		{name: "before the schema Job ends", normal: 1,
			log: `Unable to create server. Error: sql schema version compatibility check failed: ERROR: relation "schema_version" does not exist (SQLSTATE 42P01)`},
		{name: "another cause", crash: 2, log: `Unable to create server. Error: password authentication failed`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl * get pods *", out: pods},
				{match: "kubectl * logs *", out: tt.log},
			})
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			var out bytes.Buffer
			shown := map[string]bool{}

			rolloutNotes(t.Context(), k, &out, shown, time.Now())
			rolloutNotes(t.Context(), k, &out, shown, time.Now())

			require.Equal(t, tt.normal, strings.Count(out.String(), "this is normal in a first install"), out.String())
			require.Equal(t, tt.crash, strings.Count(out.String(), "press Ctrl-C"), out.String())
		})
	}
}
