package operator

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// listDatabases answers the query for the databases of a server, and rights the
// query for the rights of the owner role that follows it.
func listDatabases(server, rows, rights string) response {
	return response{match: "kubectl*exec*--dbname=postgres" + server, out: rows + "\n", next: rights + "\n"}
}

func TestMissingDatabases(t *testing.T) {
	const present = "nullify|t|owner\ntemporal|t|owner"
	split := func() *chartValues {
		values := splitDatabases()
		values.Advanced.PostgreSQL.Roles.Temporal = "temporal_owner"
		values.PostgreSQL.External.ExistingSecret = "postgres"
		values.PostgreSQL.External.Port = "6432"
		return values
	}
	tests := []struct {
		name     string
		app      response
		vuln     response
		runtime  response
		want     []string
		wantErr  error
		wantText []string
	}{
		{name: "every database exists", app: listDatabases("", present, ""), vuln: listDatabases(" --host=vuln.test", "vuln_database|t|owner", ""), runtime: listDatabases(" --host=runtime.test", "nullify|t|owner", "")},
		{name: "the app database is made for the role that signs in", app: listDatabases("", "nullify|f|owner\ntemporal|t|owner", "t"),
			vuln: listDatabases(" --host=vuln.test", "vuln_database|t|owner", ""), runtime: listDatabases(" --host=runtime.test", "nullify|t|owner", ""), want: []string{"nullify owner"}},
		{name: "a Temporal database is made for its own role", app: listDatabases("", "nullify|t|owner\ntemporal|f|owner", "t"),
			vuln: listDatabases(" --host=vuln.test", "vuln_database|t|owner", ""), runtime: listDatabases(" --host=runtime.test", "nullify|t|owner", ""), want: []string{"temporal temporal_owner"}},
		{name: "the role cannot make the database", app: listDatabases("", "nullify|f|owner\ntemporal|t|owner", "f"), wantErr: ErrDatabaseMissing,
			wantText: []string{"nullify on app.test", `psql --host=app.test --port=6432 '--username=<administrator>' --dbname=postgres --command='GRANT "owner" TO CURRENT_USER' --command='CREATE DATABASE "nullify" OWNER "owner"'`,
				`psql --host=app.test --port=6432 '--username=<administrator>' --dbname=nullify --command='CREATE EXTENSION IF NOT EXISTS "vector"'`, "Nothing changed"}},
		{name: "the database of the runtime server is for an administrator", app: listDatabases("", present, ""), vuln: listDatabases(" --host=vuln.test", "vuln_database|t|owner", ""),
			runtime: listDatabases(" --host=runtime.test", "nullify|f|owner", "t"), wantErr: ErrDatabaseMissing, wantText: []string{"nullify on runtime.test"}},
		{name: "no answer is not a missing database", app: listDatabases("", "", ""), wantErr: ErrCommand, wantText: []string{"Nothing changed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
			for _, database := range []string{"nullify", "temporal"} {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", database+".dump"), []byte("dump"), 0o600))
			}
			calls := fakeTools(t, []response{
				{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
				{match: "kubectl*exec * pg_restore --list *", out: tocAnswer(";\n2; 3079 16390 EXTENSION - vector\n3; 0 0 COMMENT - EXTENSION vector\n", 0)},
				tt.app, tt.vuln, tt.runtime,
			})

			missing, err := missingDatabases(t.Context(), testKube(), split(), dir)

			require.ErrorIs(t, err, tt.wantErr)
			for _, text := range tt.wantText {
				require.ErrorContains(t, err, text)
			}
			var got []string
			for _, database := range missing {
				got = append(got, database.name+" "+database.owner)
			}
			require.Equal(t, tt.want, got)
			require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "delete pod nullify-toolbox-")
		})
	}
}

// TestRestoreOfADroppedDatabase runs restore on an installed release whose
// database does not exist. The load of the dump fails, which ends the run.
func TestRestoreOfADroppedDatabase(t *testing.T) {
	const create = `CREATE DATABASE "nullify" OWNER "owner";`
	tests := []struct {
		name       string
		rights     string
		args       []string
		wantErr    error
		wantText   string
		wantOut    string
		wantCreate int
		wantLease  bool
	}{
		{name: "the preview names the database", rights: "t", wantOut: "These databases do not exist, and the restore makes them: nullify"},
		{name: "the preview refuses", rights: "f", wantErr: ErrDatabaseMissing, wantText: "CREATE DATABASE"},
		{name: "the restore makes the database before the load", rights: "t", args: []string{"--apply", "--confirm-release", testConfirmation}, wantErr: ErrCommand, wantText: "restore database nullify", wantCreate: 1, wantLease: true},
		{name: "the restore refuses before any change", rights: "f", args: []string{"--apply", "--confirm-release", testConfirmation}, wantErr: ErrDatabaseMissing, wantText: "Nothing changed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			holder := runHolder(t, "me@host/run-1")
			dir, key := backupFixture(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*status nullify*", out: helmDeployed},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*get values*", out: `{"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"databases\":[\"nullify\"]}"}}`},
				{match: "kubectl*get lease*", out: "", next: leaseJSON(t, holder, time.Now())},
				{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
				{match: "kubectl*get cronjobs*", out: `{"items":[]}`},
				{match: "kubectl*get deployments*", out: `{"items":[]}`},
				{match: "kubectl*get pods*", out: `{"items":[]}`},
				{match: "kubectl*get jobs*", out: `{"items":[]}`},
				{match: "kubectl*exec * pg_restore --list *", out: tocAnswer(";\n215; 1259 16385 TABLE public findings owner\n", 0)},
				{match: "kubectl*exec*--single-transaction*", exit: 3},
				listDatabases("", "nullify|f|owner", tt.rights),
			})

			out, _, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--kube-context", "prod", "--chart", "/chart"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprint(err), tt.wantText)
			require.Contains(t, out, tt.wantOut)
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantLease, strings.Contains(log, "--field-manager=nullify-maintenance"), "%s", log)
			require.NotContains(t, log, licenseTrackingSQL)
			require.Equal(t, tt.wantCreate, strings.Count(string(allInput(t, filepath.Dir(calls))), create))
		})
	}
}

// TestCreateDatabaseSQL gives the membership back also when the server refuses
// the database, and only when this script lent it.
func TestCreateDatabaseSQL(t *testing.T) {
	require.Equal(t, `SELECT current_setting('server_version_num')::int >= 160000 AS has_set_option \gset
\if :has_set_option
SELECT NOT pg_has_role(current_user, 'o''x"y', 'SET') AS lend \gset
\else
SELECT NOT pg_has_role(current_user, 'o''x"y', 'MEMBER') AS lend \gset
\endif
\if :lend
GRANT "o'x""y" TO CURRENT_USER;
\endif
\set ON_ERROR_STOP 0
CREATE DATABASE "a""b" OWNER "o'x""y";
\set failed :ERROR
\set ON_ERROR_STOP 1
\if :lend
REVOKE "o'x""y" FROM CURRENT_USER;
\endif
\if :failed
DO $$BEGIN RAISE EXCEPTION 'the database was not made'; END$$;
\endif
`, createDatabaseSQL(missingDatabase{name: `a"b`, owner: `o'x"y`}))
}

// TestCreateCommands gives an administrator commands that reach the server.
func TestCreateCommands(t *testing.T) {
	database := missingDatabase{name: "nullify", owner: "owner"}
	for _, tt := range []struct{ name, mode, port, want string }{
		{name: "an external server", mode: "external", want: `  psql --host=db.test --port=5432 '--username=<administrator>' --dbname=postgres `},
		{name: "an external server on another port", mode: "external", port: "6432", want: `  psql --host=db.test --port=6432 '--username=<administrator>' --dbname=postgres `},
		{name: "a server in the cluster", mode: "cloudnativepg", want: `  kubectl --context prod --namespace nullify exec '<primary PostgreSQL Pod>' -- psql '--username=<administrator>' --dbname=postgres `},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.PostgreSQL.Mode, values.PostgreSQL.External.Port = tt.mode, scalar(tt.port)

			got := createCommands(testKube(), values, database, "db.test", nil)

			require.Equal(t, tt.want+`--command='GRANT "owner" TO CURRENT_USER' --command='CREATE DATABASE "nullify" OWNER "owner"'`, got)
		})
	}
}

func TestCreateDatabasesMakesNoPodWithoutAMissingDatabase(t *testing.T) {
	calls := fakeTools(t, nil)

	require.NoError(t, createDatabases(t.Context(), testKube(), splitDatabases(), nil))

	require.Empty(t, loggedCalls(t, calls))
}
