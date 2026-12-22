package operator

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHookLogs checks that the end of the log of a failed container is printed
// when its Pod is gone at the end of helm, and that no credential is in it.
func TestHookLogs(t *testing.T) {
	interval := hookLogInterval
	hookLogInterval = 10 * time.Millisecond
	t.Cleanup(func() { hookLogInterval = interval })
	const gone = `{"items":[]}`
	const restarted = `{"items":[{"metadata":{"name":"nullify-migrate-x1"},"status":{"initContainerStatuses":[` +
		`{"name":"tenant","state":{"terminated":{"exitCode":0}}},` +
		`{"name":"vuln-database","restartCount":1,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1}}}]}}]}`
	again := strings.Replace(restarted, `"restartCount":1`, `"restartCount":2`, 1)
	running := strings.Replace(again, `"waiting":{"reason":"CrashLoopBackOff"}`, `"running":{}`, 1)
	const ended = `{"items":[{"metadata":{"name":"nullify-preflight-x1"},"status":{"containerStatuses":[{"name":"preflight","state":{"terminated":{"exitCode":2}}}]}}]}`
	const passed = `{"items":[{"metadata":{"name":"nullify-preflight-x1"},"status":{"containerStatuses":[{"name":"preflight","state":{"terminated":{"exitCode":0}}}]}}]}`
	tests := []struct {
		name string
		pods response
		end  string
		log  response
		want string
	}{
		{name: "a container that restarts, and a Pod that is gone", pods: response{out: gone, next: restarted}, end: gone,
			log:  response{match: "kubectl*logs nullify-migrate-x1 -c vuln-database --tail=40 --limit-bytes=65536 --previous", out: "schema \"vuln_database\" does not exist\n"},
			want: "nullify selfhosted: container vuln-database of Pod nullify-migrate-x1 failed with exit code 1. The end of its log:\nschema \"vuln_database\" does not exist\n"},
		{name: "a container that ended", pods: response{out: gone, next: ended}, end: ended,
			log:  response{match: "kubectl*logs nullify-preflight-x1 -c preflight --tail=40 --limit-bytes=65536", out: "FAIL postgres.connect\n"},
			want: "nullify selfhosted: container preflight of Pod nullify-preflight-x1 failed with exit code 2. The end of its log:\nFAIL postgres.connect\n"},
		{name: "a connection string, a password and a token", pods: response{out: gone, next: ended}, end: ended,
			log: response{match: "kubectl*logs nullify-preflight-x1*", out: "connect postgres://app:example-password@db.example:5432/nullify\nPGPASSWORD=example-password\nALTER ROLE app PASSWORD 'example-password'\n{\"password\":\"example-password\"}\n"},
			want: "nullify selfhosted: container preflight of Pod nullify-preflight-x1 failed with exit code 2. The end of its log:\n" +
				"connect postgres://%5BREDACTED%5D@db.example:5432/nullify\nPGPASSWORD=[REDACTED]\nALTER ROLE app PASSWORD '[REDACTED]'\n{\"password\":\"[REDACTED]\"}\n"},
		{name: "a container that passed", pods: response{out: gone, next: passed}, end: passed, want: ""},
		{name: "a container from before helm that fails again", pods: response{out: restarted, next: again}, end: gone,
			log:  response{match: "kubectl*logs nullify-migrate-x1 -c vuln-database --tail=40 --limit-bytes=65536 --previous", out: "schema \"vuln_database\" does not exist\n"},
			want: "nullify selfhosted: container vuln-database of Pod nullify-migrate-x1 failed with exit code 1. The end of its log:\nschema \"vuln_database\" does not exist\n"},
		{name: "a container from before helm that only starts again", pods: response{out: restarted, next: running}, end: running, want: ""},
		{name: "a container that failed before helm started", pods: response{out: ended, next: ended}, end: ended, want: ""},
		{name: "Pods that cannot be read", pods: response{exit: 1, stderr: "Forbidden"},
			want: "nullify selfhosted: the Pods of the preflight and migration Jobs cannot be read, so a failure can be missing here: command failed: kubectl get pods: exit 1: Forbidden\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.pods.match = "kubectl*get pods*"
			calls := fakeTools(t, []response{tt.pods, tt.log})
			k := testKube()

			logs := followHookLogs(t.Context(), k)
			require.Eventually(t, func() bool { return len(callsWith(t, calls, "get pods")) > 2 }, 10*time.Second, 10*time.Millisecond)
			logs.stop()
			require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "out.0"), []byte(tt.end), 0o600))
			logs.print(t.Context())

			require.Equal(t, tt.want, k.stderr.(*bytes.Buffer).String())
		})
	}
}

// TestHookLogsOfAnInterruptedRun checks that a run that the operator interrupted
// reads nothing more and does not say that the Pods cannot be read.
func TestHookLogsOfAnInterruptedRun(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl*get pods*", out: `{"items":[]}`}})
	k := testKube()
	ctx, cancel := context.WithCancel(t.Context())
	logs := followHookLogs(ctx, k)
	before := len(loggedCalls(t, calls))

	cancel()
	logs.stop()
	logs.print(ctx)

	require.Empty(t, k.stderr.(*bytes.Buffer).String())
	require.Len(t, loggedCalls(t, calls), before)
}
