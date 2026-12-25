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
	const (
		started = `{"kind":"image_sbom","started":"2026-12-25T04:01:31+00:00","recent":true,"refused":0,"since":null,"last":null,"reason":""}`
		refused = `{"kind":"sbom","started":"2026-12-25T03:45:55+00:00","recent":true,"refused":2,"since":"2026-12-25T03:58:27+00:00","last":"2026-12-25T03:59:40.5+00:00","reason":"start sandbox guest:\n\u001bopen the port with token=example-canary"}`
		unknown = `{"kind":"native_lockfile","started":null,"recent":false,"refused":0,"since":null,"last":null,"reason":""}`
	)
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
		{name: "one kind refused", answer: response{out: "[" + started + "," + unknown + "," + refused + "]"}, want: "WARN  sandbox starts: the release refuses sandboxes, so this work does not finish. " +
			"dependency scan of a repository: refused since 2026-12-25T03:58:27Z (2 times, the last at 2026-12-25T03:59:40Z): start sandbox guest: open the port with token=[REDACTED]; " +
			"scan of a container image: started at 2026-12-25T04:01:31Z; lockfile of a dependency fix: unknown, no start in the last 7 days (fix: "},
		{name: "one kind unknown", answer: response{out: "[" + started + "," + unknown + "]"}, want: "PASS  sandbox starts: scan of a container image: started at 2026-12-25T04:01:31Z; lockfile of a dependency fix: unknown, no start in the last 7 days\n"},
		{name: "no sandbox yet", answer: response{out: "[" + unknown + "]"}, want: "NOT CHECKED  sandbox starts: lockfile of a dependency fix: unknown, no start in the last 7 days (fix: start a dependency scan"},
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
		started = "('sbom', 'succeeded', 'job-1', NULL, NULL, now() - interval '9 hours', now() - interval '8 hours', now() - interval '8 hours')"
		refused = "('sbom', 'failed', NULL, 'start_refused', 'the first reason', now() - interval '7 hours', NULL, now() - interval '7 hours')"
		again   = "('sbom', 'failed', NULL, 'start_refused', 'the last reason', now() - interval '6 hours', NULL, now() - interval '6 hours')"
		image   = "('image_sbom', 'succeeded', 'job-2', NULL, NULL, now() - interval '5 hours', now() - interval '5 hours', now() - interval '4 hours')"
		request = "('native_lockfile_request', 'running', 'job-3', NULL, NULL, now() - interval '5 hours', NULL, NULL)"
		later   = "('sbom', 'running', 'job-4', NULL, NULL, now() - interval '7 hours', now() - interval '3 hours', NULL)"
		old     = "('image_sbom', 'succeeded', 'job-5', NULL, NULL, now() - interval '8 days', now() - interval '8 days', now() - interval '8 days')"
		other   = "('sbom', 'failed', NULL, 'other', 'kubesandbox: the isolation probe did not prove that the network policies are enforced', now(), NULL, now())"
	)
	type start struct {
		kind    string
		recent  bool
		refused int
		reason  string
	}
	tests := []struct {
		name       string
		rows       []string
		want       []start
		wantStatus string
	}{
		{name: "every start since the last sandbox is refused", rows: []string{started, refused, again}, wantStatus: statusWarn,
			want: []start{{kind: "image_sbom"}, {kind: "native_lockfile"}, {kind: "sbom", recent: true, refused: 2, reason: "the last reason"}}},
		{name: "one kind is refused, then another kind starts", rows: []string{refused, image}, wantStatus: statusWarn,
			want: []start{{kind: "image_sbom", recent: true}, {kind: "native_lockfile"}, {kind: "sbom", refused: 1, reason: "the first reason"}}},
		{name: "one kind is refused, then a lockfile request waits", rows: []string{refused, request}, wantStatus: statusWarn,
			want: []start{{kind: "image_sbom"}, {kind: "native_lockfile"}, {kind: "sbom", refused: 1, reason: "the first reason"}}},
		{name: "the refused kind starts again", rows: []string{started, refused, again, later}, wantStatus: statusPass,
			want: []start{{kind: "image_sbom"}, {kind: "native_lockfile"}, {kind: "sbom", recent: true}}},
		{name: "a start of 8 days ago is unknown", rows: []string{old}, wantStatus: statusNotChecked,
			want: []start{{kind: "image_sbom"}, {kind: "native_lockfile"}, {kind: "sbom"}}},
		{name: "a release that does not record the refusal", rows: []string{other}, wantStatus: statusNotChecked,
			want: []start{{kind: "image_sbom"}, {kind: "native_lockfile"}, {kind: "sbom"}}},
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
			var starts []sandboxStarts
			require.NoError(t, json.Unmarshal([]byte(out[strings.Index(out, "["):]), &starts), out)

			var got []start
			for _, s := range starts {
				got = append(got, start{kind: s.Kind, recent: s.Recent, refused: s.Refused, reason: s.Reason})
			}
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantStatus, sandboxStartsResult(starts).status)
		})
	}
}
