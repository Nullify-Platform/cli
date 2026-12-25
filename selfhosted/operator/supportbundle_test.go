package operator

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactBundleOutput(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{
			name: "pod log with structured credentials and a probe message",
			data: "[pod/nullify-api/api] {\"msg\":\"sign-in failed\",\"password\":\"example-password\"}\n[pod/nullify-api/api] readiness probe failed\n",
			want: "[pod/nullify-api/api] {\"msg\":\"sign-in failed\",\"password\":\"[REDACTED]\"}\n[pod/nullify-api/api] readiness probe failed\n",
		},
		{
			name: "diagnostic URL with database credentials",
			data: "connect to postgres://operator:example-password@db.example.com/nullify failed\n",
			want: "connect to postgres://%5BREDACTED%5D@db.example.com/nullify failed\n",
		},
		{
			name: "console log entry with a JSON field after the message",
			data: "[pod/nullify-api/api] 2026-12-09T00:00:00Z INFO sign-in failed {\"user\":\"admin\",\"password\":\"example-password\"}\n",
			want: "[pod/nullify-api/api] 2026-12-09T00:00:00Z INFO sign-in failed {\"user\":\"admin\",\"password\":\"[REDACTED]\"}\n",
		},
		{
			name: "JSON annotation inside describe output",
			data: "Annotations: config: {\"endpoint\":\"https://gitlab.example.com\",\"clientSecret\":\"example-secret\"}\n",
			want: "Annotations: config: {\"endpoint\":\"https://gitlab.example.com\",\"clientSecret\":\"[REDACTED]\"}\n",
		},
		{
			name: "failed SQL role statement in a PostgreSQL log",
			data: "[pod/nullify-postgresql-0/postgresql] STATEMENT:  ALTER ROLE \"nullify_readonly\" LOGIN PASSWORD 'example-pass''word'\n",
			want: "[pod/nullify-postgresql-0/postgresql] STATEMENT:  ALTER ROLE \"nullify_readonly\" LOGIN PASSWORD '[REDACTED]'\n",
		},
		{
			name: "environment variables with a password name and no separator",
			data: "PGPASSWORD=example-pg-pass psql\n    PGPASSWORD:  example-describe-pass\n    NULLIFY_DB_PASS: example-db-pass\n    POSTGRES_PASSWD=example-passwd\n",
			want: "PGPASSWORD=[REDACTED] psql\n    PGPASSWORD:  [REDACTED]\n    NULLIFY_DB_PASS: [REDACTED]\n    POSTGRES_PASSWD=[REDACTED]\n",
		},
		{
			name: "SQL password literal with escape-string syntax",
			data: `STATEMENT:  ALTER ROLE "nullify" LOGIN PASSWORD E'example\\pass''word' VALID UNTIL 'infinity'` + "\n",
			want: `STATEMENT:  ALTER ROLE "nullify" LOGIN PASSWORD '[REDACTED]' VALID UNTIL 'infinity'` + "\n",
		},
		{
			name: "SQL password literals with dollar quoting",
			data: "CREATE ROLE a PASSWORD $$example-pass$$ LOGIN; CREATE ROLE b PASSWORD $tag$example-'pass$tag$ LOGIN\n",
			want: "CREATE ROLE a PASSWORD $$[REDACTED]$$ LOGIN; CREATE ROLE b PASSWORD $tag$[REDACTED]$tag$ LOGIN\n",
		},
		{
			name: "SQL password literal with no closing quote",
			data: "STATEMENT:  ALTER ROLE a PASSWORD $$example-pass\nnext line\n",
			want: "STATEMENT:  ALTER ROLE a PASSWORD $$[REDACTED]\nnext line\n",
		},
		{
			name: "escaped JSON inside plain text",
			data: `request failed body={\"user\":\"admin\",\"password\":\"example\\\"pass\",\"note\":\"ok\"}` + "\n",
			want: `request failed body={\"user\":\"admin\",\"password\":\"[REDACTED]\",\"note\":\"ok\"}` + "\n",
		},
		{
			name: "harmless settings and narration",
			data: "password_reset_enabled: true\nbypass: false\nPASSWORD %L\nsession started for user admin\n",
			want: "password_reset_enabled: true\nbypass: false\nPASSWORD %L\nsession started for user admin\n",
		},
		{
			name: "private key across log lines",
			data: "failed to parse -----BEGIN PRIVATE KEY-----\nexample-private-key\n-----END PRIVATE KEY-----\n",
			want: "failed to parse [REDACTED]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, string(redactBundleOutput([]byte(tt.data))))
		})
	}
}

func TestRedactBundleValues(t *testing.T) {
	data := []byte(`{"advanced":{"secretParams":{"values":{"custom":"example-token"}},"integrations":{"gitlab":{"existingSecret":"gitlab-oauth"}},"endpoint":"https://user:example-password@gitlab.example.com"},"apiKey":"example-key","postgresql":{"password":12345678,"port":5432}}`)
	want := `advanced:
    endpoint: https://%5BREDACTED%5D@gitlab.example.com
    integrations:
        gitlab:
            existingSecret: gitlab-oauth
    secretParams:
        values:
            custom: REDACTED
apiKey: REDACTED
postgresql:
    password: REDACTED
    port: 5432
`
	require.Equal(t, want, string(redactValues(data)))
}

func TestSupportBundleSummaryOnly(t *testing.T) {
	const call = "kubectl --namespace private-namespace get pods --selector app.kubernetes.io/instance=private-release -o json"
	const pods = `{"items":[
 {"metadata":{"name":"private-name","labels":{"app.kubernetes.io/instance":"private-release"}},"spec":{"env":"private-config"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","message":"private-detail"}],"containerStatuses":[{"name":"private-container","restartCount":3,"lastState":{"terminated":{"reason":"OOMKilled","message":"private-kernel-data"}}}]}},
 {"metadata":{"labels":{"app.kubernetes.io/instance":"private-release"}},"status":{"phase":"Failed","initContainerStatuses":[{"restartCount":1,"state":{"terminated":{"reason":"OOMKilled"}},"lastState":{"terminated":{"reason":"OOMKilled"}}}]}},
 {"metadata":{"labels":{"app.kubernetes.io/instance":"private-release"}},"status":{"phase":"Pending"}},
 {"metadata":{"labels":{"app.kubernetes.io/instance":"private-release"}},"status":{"phase":"Succeeded"}},
 {"metadata":{"labels":{"app.kubernetes.io/instance":"another-release"}},"status":{"phase":"Failed","containerStatuses":[{"restartCount":30}]}},
 {"status":{"phase":"Failed"}}
 ]}`
	calls := fakeTools(t, []response{{match: call, out: pods}})
	k := &kube{namespace: "private-namespace", release: "private-release", stdout: io.Discard}
	output := filepath.Join(t.TempDir(), "summary.tar.gz")
	require.NoError(t, supportBundle(t.Context(), k, output, "", true))
	require.Equal(t, []string{call}, loggedCalls(t, calls))

	f, err := os.Open(output)
	require.NoError(t, err)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	require.NoError(t, err)
	defer gz.Close()
	archive := tar.NewReader(gz)
	h, err := archive.Next()
	require.NoError(t, err)
	require.Equal(t, "nullify-support/summary.json", h.Name)
	data, err := io.ReadAll(archive)
	require.NoError(t, err)
	require.NotContains(t, string(data), "private")
	require.JSONEq(t, `{"readyPods":1,"notReadyPods":1,"failedPods":1,"containerRestarts":4,"oomKilledContainers":2}`, string(data))
	_, err = archive.Next()
	require.ErrorIs(t, err, io.EOF)
}

func TestSupportBundleSummaryFailureCreatesNoArchive(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl *", exit: 1, stderr: "private-error"}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: io.Discard}
	output := filepath.Join(t.TempDir(), "summary.tar.gz")
	require.ErrorIs(t, supportBundle(t.Context(), k, output, "", true), ErrCommand)
	require.NoFileExists(t, output)
}

func TestSupportBundleBoundsThePodLogs(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "kubectl get pods --namespace nullify --output=json", out: `{"items":[{"metadata":{"name":"api-0"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}`},
		{match: "kubectl*", out: "log line\n"},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	var archive bytes.Buffer
	b := &bundle{k: k, archive: tar.NewWriter(&archive)}

	b.podDetails(t.Context(), "nullify", "namespaces/nullify/", "24h")

	logged, err := os.ReadFile(calls)
	require.NoError(t, err)
	require.Contains(t, string(logged), "kubectl logs api-0 --namespace nullify --all-containers --prefix --since=24h --limit-bytes=5242880\n")
}

// TestSupportBundleReadsTheLogOfEachCrashedContainer collects a Pod whose init
// container ran once and whose main container restarted. kubectl fails for all
// containers when one of them has no log.
func TestSupportBundleReadsTheLogOfEachCrashedContainer(t *testing.T) {
	const (
		dir      = "nullify-support/logs/api-0"
		pods     = `{"items":[{"metadata":{"name":"api-0"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"initContainerStatuses":[{"name":"wait"}],"containerStatuses":[{"name":"api","restartCount":2},{"name":"proxy"}]}}]}`
		notFound = `previous terminated container "wait" in pod "api-0" not found`
		waiting  = `container "proxy" in pod "api-0" is waiting to start: PodInitializing`
	)
	crash := response{match: "kubectl logs api-0 *--container=api --prefix --previous*", out: `[pod/api-0/api] {"msg":"start","password":["hunter2secret"]}` + "\n[pod/api-0/api] fatal: no licence, password=hunter2secret\n"}
	masked := `[pod/api-0/api] {"msg":"start","password":"[REDACTED]"}` + "\n[pod/api-0/api] fatal: no licence, password=[REDACTED]\n"
	for _, tt := range []struct {
		name      string
		responses []response
		want      map[string]string
		failures  []string
	}{
		{name: "the container that restarted", responses: []response{crash},
			want: map[string]string{dir + ".log": "now\n", dir + ".api.previous.log": masked}},
		{name: "a container has no log yet", responses: []response{crash, {match: "kubectl logs api-0 *--container=api --prefix --since=*", out: crash.out}, {match: "kubectl logs api-0 *--all-containers*", exit: 1, stderr: waiting}, {match: "kubectl logs api-0 *--container=proxy*", exit: 1, stderr: waiting}},
			want:     map[string]string{dir + ".wait.log": "now\n", dir + ".api.log": masked, dir + ".api.previous.log": masked},
			failures: []string{`logs/api-0.proxy.log: command failed: kubectl logs api-0: exit 1: ` + waiting}},
		{name: "the earlier run is gone", responses: []response{{match: crash.match, exit: 1, stderr: "not found"}},
			want:     map[string]string{dir + ".log": "now\n"},
			failures: []string{"logs/api-0.api.previous.log: command failed: kubectl logs api-0: exit 1: not found"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, append(tt.responses,
				response{match: "kubectl get pods *", out: pods},
				response{match: "kubectl logs api-0 *--all-containers*--previous*", exit: 1, stderr: notFound},
				response{match: "kubectl logs api-0 *", out: "now\n"}))
			var buffer bytes.Buffer
			b := &bundle{k: &kube{namespace: "nullify", release: "nullify"}, archive: tar.NewWriter(&buffer)}

			b.podDetails(t.Context(), "nullify", "", "24h")
			require.NoError(t, b.archive.Close())

			got := map[string]string{}
			archive := tar.NewReader(&buffer)
			for header, err := archive.Next(); err != io.EOF; header, err = archive.Next() {
				require.NoError(t, err)
				data, err := io.ReadAll(archive)
				require.NoError(t, err)
				got[header.Name] = string(data)
			}
			require.Equal(t, tt.want, got)
			require.Len(t, b.failures, len(tt.failures), "%v", b.failures)
			for i, failure := range tt.failures {
				require.Contains(t, b.failures[i], failure)
			}
		})
	}
}

// TestRedactValuesMasksEnvironmentVariableCredentials checks that a
// credential in an env map of the values, whose name has underscores, is
// masked, and that a plain setting stays.
func TestRedactValuesMasksEnvironmentVariableCredentials(t *testing.T) {
	data := []byte(`{"advanced":{"api":{"env":{"OPENAI_API_KEY":"abc","SIGNING_KEY":"x","ENCRYPTION_KEY":"y","PRIVATE_KEY":"z","LOG_LEVEL":"debug"}}}}`)
	want := `advanced:
    api:
        env:
            ENCRYPTION_KEY: REDACTED
            LOG_LEVEL: debug
            OPENAI_API_KEY: REDACTED
            PRIVATE_KEY: REDACTED
            SIGNING_KEY: REDACTED
`
	require.Equal(t, want, string(redactValues(data)))
}

func TestRedactBundleValuesMasksCredentialsInText(t *testing.T) {
	tests := []struct {
		name, values, secret string
	}{
		{name: "a key that ends in PASS", values: `{"advanced":{"api":{"env":{"SMTP_PASS":"smtp-secret-1"}}}}`, secret: "smtp-secret-1"},
		{name: "a camel case key that ends in Pass", values: `{"smtp":{"relayPass":"smtp-secret-2"}}`, secret: "smtp-secret-2"},
		{name: "a lower case key that ends in pass", values: `{"db":{"dbpass":"db-secret-5"}}`, secret: "db-secret-5"},
		{name: "a second lower case key that ends in pass", values: `{"db":{"adminpass":"admin-secret-6"}}`, secret: "admin-secret-6"},
		{name: "an upper case key that ends in PASS", values: `{"env":{"DBPASS":"db-secret-7"}}`, secret: "db-secret-7"},
		{name: "an environment variable in a command", values: `{"advanced":{"jobs":{"args":["PGPASSWORD=pg-secret-3 psql"]}}}`, secret: "pg-secret-3"},
		{name: "a SQL password literal", values: `{"advanced":{"postgresql":{"initSQL":"ALTER ROLE app PASSWORD 'sql-secret-4'"}}}`, secret: "sql-secret-4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotContains(t, string(redactBundleValues([]byte(tt.values))), tt.secret)
		})
	}
}

func TestRedactBundleValuesKeepsWordsThatEndInPass(t *testing.T) {
	for _, key := range []string{"bypass", "compass", "proxyBypass", "BYPASS"} {
		t.Run(key, func(t *testing.T) {
			require.False(t, credentialKey(key))
		})
	}
}
