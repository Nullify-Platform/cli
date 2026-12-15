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
 {"metadata":{"name":"nullify-vulndb-refresh-1","labels":{"app.kubernetes.io/component":"vulndb-refresh"}},"status":{"phase":"Pending",
  "initContainerStatuses":[
   {"name":"ca-bundle","state":{"terminated":{"reason":"Completed"}}},
   {"name":"wait-for-schema","state":{"terminated":{"reason":"Completed"}}},
   {"name":"osv","state":{"terminated":{"reason":"Completed"}}},
   {"name":"osv-advisories","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}]}`

func TestCrashLoops(t *testing.T) {
	require.Equal(t, []crashingContainer{{pod: "nullify-api-1", container: "api", restarts: 4}}, crashLoops(decodeJSON[podList](t, hintPods)))
}

func TestVulnDataImport(t *testing.T) {
	sources, started := vulnDataImport(decodeJSON[podList](t, hintPods))
	require.Equal(t, []string{"osv-advisories"}, sources)
	require.Equal(t, time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), started)

	sources, _ = vulnDataImport(decodeJSON[podList](t, `{"items":[{"metadata":{"name":"nullify-api-1","labels":{"app.kubernetes.io/component":"api"}},"status":{"phase":"Running","containerStatuses":[{"name":"api","state":{"running":{"startedAt":"2026-12-16T10:00:00Z"}}}]}}]}`))
	require.Empty(t, sources)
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
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	watchRollout(ctx, k, &out, 50*time.Millisecond)

	text := out.String()
	require.Equal(t, 1, bytes.Count(out.Bytes(), []byte("container api crashed")), text)
	require.Contains(t, text, "pod nullify-api-1: container api crashed 4 times: start api: licence is for a different install")
	require.Contains(t, text, "press Ctrl-C, fix the cause and run setup again")
	require.Contains(t, text, "0 of 2 workloads ready: waiting for deployment/nullify-api 0/1 ready, 1 updated; deployment/nullify-vuln-database 0/1 ready, 1 updated (vuln-database is ready after the first vulnerability data import: osv-advisories, running for ")
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "nullify-worker-1")
}
