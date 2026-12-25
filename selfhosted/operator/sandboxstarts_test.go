package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHealthAndDoctorTellThatSandboxesAreRefused checks that both commands show
// the state of the database.
func TestHealthAndDoctorTellThatSandboxesAreRefused(t *testing.T) {
	const refused = `{"started":"2026-12-25T03:45:55+00:00","refused":2,"since":"2026-12-25T03:58:27+00:00","last":"2026-12-25T03:59:40.5+00:00","reason":"start sandbox guest:\n\u001bopen the port with token=example-canary"}`
	commands := []struct {
		name  string
		check func(context.Context, *kube, *chartValues, *report)
	}{
		{name: "health", check: checkToolboxHealth},
		{name: "doctor", check: checkInstalledDatabase},
	}
	states := []struct {
		name   string
		answer response
		want   string
	}{
		{name: "refused", answer: response{out: refused}, want: "WARN  sandbox starts: the release refuses its sandboxes since 2026-12-25T03:58:27Z (2 refused, the last at 2026-12-25T03:59:40Z), so dependency scans do not finish: start sandbox guest: open the port with token=[REDACTED] (fix: "},
		{name: "a sandbox started again", answer: response{out: `{"started":"2026-12-25T04:01:31+00:00","refused":0,"since":null,"last":null,"reason":""}`}, want: "PASS  sandbox starts: the last sandbox started at 2026-12-25T04:01:31Z\n"},
		{name: "no sandbox yet", answer: response{out: `{"started":null,"refused":0,"since":null,"last":null,"reason":""}`}, want: "PASS  sandbox starts: no refused sandbox is recorded\n"},
		{name: "a database that does not answer", answer: response{exit: 1}, want: "WARN  sandbox starts: read the starts of the sandboxes: "},
	}
	for _, command := range commands {
		for _, state := range states {
			t.Run(command.name+", "+state.name, func(t *testing.T) {
				state.answer.match = "kubectl*exec*psql*sandbox_jobs*--dbname=appdb*"
				fakeTools(t, []response{state.answer,
					{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}],"containers":[{"name":"api","image":"api"}]}}}}`}})
				values := &chartValues{}
				require.NoError(t, json.Unmarshal([]byte(`{"advanced":{"postgresql":{"databases":{"app":"appdb"}}}}`), values))
				var out bytes.Buffer

				command.check(t.Context(), testKube(), values, &report{out: &out})

				require.Contains(t, out.String(), state.want)
			})
		}
	}
}

// TestIntegrationSandboxStarts runs the query on PostgreSQL in Docker.
func TestIntegrationSandboxStarts(t *testing.T) {
	const (
		table = "CREATE TABLE sandbox_jobs (kind text, state text, backend_handle text, failure_class text, failure_reason text, started_at timestamptz, running_at timestamptz, completed_at timestamptz);\n" +
			"INSERT INTO sandbox_jobs VALUES "
		started     = "('image_sbom', 'succeeded', 'job-1', NULL, NULL, '2026-12-25 03:40Z', '2026-12-25 03:45Z', '2026-12-25 03:50Z')"
		refused     = "('image_sbom', 'failed', NULL, 'start_refused', 'the first reason', '2026-12-25 03:57Z', NULL, '2026-12-25 03:58Z')"
		again       = "('image_sbom', 'failed', NULL, 'start_refused', 'the last reason', '2026-12-25 03:59Z', NULL, '2026-12-25 04:00Z')"
		request     = "('native_lockfile_request', 'running', 'job-3', NULL, NULL, '2026-12-25 04:05Z', NULL, NULL)"
		later       = "('image_sbom', 'running', 'job-2', NULL, NULL, '2026-12-25 03:59Z', '2026-12-25 04:02Z', NULL)"
		unknown     = "('image_sbom', 'failed', NULL, 'other', 'kubesandbox: the isolation probe did not prove that the network policies are enforced', '2026-12-25 04:03Z', NULL, '2026-12-25 04:04Z')"
		refusedText = "the release refuses its sandboxes since "
	)
	tests := []struct {
		name       string
		rows       []string
		wantStatus string
		wantDetail string
	}{
		{name: "every start since the last sandbox is refused", rows: []string{started, refused, again}, wantStatus: statusWarn,
			wantDetail: refusedText + "2026-12-25T03:58:00Z (2 refused, the last at 2026-12-25T04:00:00Z), so dependency scans do not finish: the last reason"},
		{name: "a lockfile request starts no sandbox", rows: []string{refused, request}, wantStatus: statusWarn,
			wantDetail: refusedText + "2026-12-25T03:58:00Z (1 refused, the last at 2026-12-25T03:58:00Z), so dependency scans do not finish: the first reason"},
		{name: "no sandbox started yet", rows: []string{refused}, wantStatus: statusWarn,
			wantDetail: refusedText + "2026-12-25T03:58:00Z (1 refused, the last at 2026-12-25T03:58:00Z), so dependency scans do not finish: the first reason"},
		{name: "a job from before the last refusal started its sandbox after it", rows: []string{started, refused, again, later}, wantStatus: statusPass, wantDetail: "the last sandbox started at 2026-12-25T04:02:00Z"},
		{name: "a release that does not record the refusal", rows: []string{unknown}, wantStatus: statusPass, wantDetail: "no refused sandbox is recorded"},
	}

	docker, err := exec.LookPath("docker")
	require.NoError(t, err)
	out, err := exec.CommandContext(t.Context(), docker, "run", "-d", "--rm", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine").Output()
	require.NoError(t, err)
	container := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.CommandContext(context.Background(), docker, "rm", "-f", container).Run() })
	psql := func(script string) (string, error) {
		command := exec.CommandContext(t.Context(), docker, "exec", "-i", container, "psql", "-h", "127.0.0.1", "-U", "postgres", "-XAtq", "-v", "ON_ERROR_STOP=1", "--file=-")
		command.Stdin = strings.NewReader(script)
		out, err := command.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	require.Eventually(t, func() bool { _, err := psql("SELECT 1"); return err == nil }, 2*time.Minute, time.Second)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := psql("DROP TABLE IF EXISTS sandbox_jobs;\n" + table + strings.Join(tt.rows, ", ") + ";\n" + sandboxStartsSQL)
			require.NoError(t, err, out)
			var state sandboxStartState
			require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "{"):]), &state), out)

			got := state.result()

			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
		})
	}
}
