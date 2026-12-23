package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestCheckRoleSignIns checks that a wrong password of a workload role is a row
// of its own with the Secret, the key and a command, and that no row has a password.
func TestCheckRoleSignIns(t *testing.T) {
	const refused = "psql: error: connection to server at \"nullify-postgresql\" (10.0.0.9), port 5432 failed: FATAL:  password authentication failed for user \"nullify_app\"\ncommand terminated with exit code 2"
	const signIn = "kubectl*exec -i nullify-toolbox-a1b2c3 -c toolbox -- sh -c * -w -XAtq --dbname=* --username="
	passed := func(n int) checkResult {
		return checkResult{check: signInCheck, status: statusPass, detail: fmt.Sprintf("%d sign-ins with the passwords of Secret nullify-postgresql work", n)}
	}
	wrong := func(server, command string) checkResult {
		return checkResult{check: signInCheck, status: statusFail,
			detail: server + " refuses role nullify_app with the password that the Pods read from key app-password of Secret nullify-postgresql: the password is wrong or the role does not exist. The Pods that use this role do not get ready",
			fix: "give the role the password of the Secret: kubectl --context prod --namespace nullify get secret nullify-postgresql -o go-template='SELECT format($f$ALTER ROLE %I PASSWORD %L$f$, r.rolname, rtrim($nullify${{index .data \"app-password\" | base64decode}}$nullify$, chr(13) || chr(10))) FROM pg_roles r " +
				`WHERE r.rolname = $r$nullify_app$r$ AND EXISTS (SELECT FROM pg_roles a WHERE a.rolname = current_user AND (a.rolsuper OR a.rolcreaterole AND (current_setting($s$server_version_num$s$)::int < 160000 OR pg_has_role(a.oid, r.oid, $m$MEMBER WITH ADMIN OPTION$m$)))) \gexec' | ` + command +
				". It prints ALTER ROLE; when it prints nothing, the role does not exist or the administrator may not change it. If the Secret has the wrong password, correct key app-password of Secret nullify-postgresql instead; the Pods read it again in about a minute"}
	}
	const items = `"items":{"app-password":"nullify_app","owner-password":"postgres","readonly-password":"nullify_readonly","vulndb-app-password":"vulndb_app"}`
	secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"app-password": []byte("example-password\n"), "readonly-password": []byte("example-password"), "vulndb-app-password": []byte("example-password")})})
	require.NoError(t, err)
	tests := []struct {
		name      string
		values    string
		facts     string
		responses []response
		want      []checkResult
		wantCalls int
		wantHosts []string
	}{
		{name: "each password is right", values: `{"postgresql":{"mode":"internal"}}`, want: []checkResult{passed(2)}, wantCalls: 2},
		{name: "the vulnerability database has roles of its own", values: `{"postgresql":{"mode":"internal"},"advanced":{"vulnDatabase":{"enabled":true}}}`, want: []checkResult{passed(3)}, wantCalls: 3},
		{name: "a wrong password in the bundled server", values: `{"postgresql":{"mode":"internal"}}`, responses: []response{{match: signIn + "nullify_app", exit: 2, stderr: refused}},
			want:      []checkResult{wrong("nullify-postgresql", "kubectl --context prod --namespace nullify exec -i statefulset/nullify-postgresql -- psql -X -v ON_ERROR_STOP=1 -d postgres -U postgres"), passed(1)},
			wantCalls: 2},
		{name: "a wrong password in an external server", values: `{"postgresql":{"mode":"external","external":{"host":"db.example","port":5433}}}`, facts: `"postgresHost":"db.example",`,
			responses: []response{{match: signIn + "nullify_app", exit: 2, stderr: refused}},
			want:      []checkResult{wrong("db.example", `psql -X -v ON_ERROR_STOP=1 "host=db.example port=5433 dbname=postgres user=<administrator>"`), passed(1)}, wantCalls: 2},
		{name: "a role that signs in and has no access to the database", values: `{"postgresql":{"mode":"internal"}}`,
			responses: []response{{match: signIn + "nullify_readonly", exit: 2, stderr: `FATAL:  permission denied for database "nullify"` + "\ncommand terminated with exit code 2"}}, want: []checkResult{passed(2)}, wantCalls: 2},
		{name: "a second server for the runtime data", values: `{"postgresql":{"mode":"external","external":{"host":"db.example","hosts":{"runtime":"runtime.example"}}}}`, facts: `"postgresHost":"db.example",`, want: []checkResult{passed(4)}, wantCalls: 4},
		{name: "a server of its own for the vulnerability database", values: `{"postgresql":{"mode":"external","external":{"host":"db.example","hosts":{"vulnDatabase":"vulndb.example"}}},"advanced":{"vulnDatabase":{"enabled":true}}}`, facts: `"postgresHost":"db.example",`,
			want: []checkResult{passed(3)}, wantCalls: 3, wantHosts: []string{"--dbname=vuln_database --username=vulndb_app --host=vulndb.example"}},
		{name: "a wrong password in CloudNativePG", values: `{"postgresql":{"mode":"cloudnativepg"}}`, facts: `"postgresHost":"nullify-pg-rw.nullify.svc",`, responses: []response{{match: signIn + "nullify_app", exit: 2, stderr: refused}},
			want: []checkResult{wrong("nullify-pg-rw.nullify.svc", "kubectl --context prod --namespace nullify exec -i service/nullify-pg-rw -- psql -X -v ON_ERROR_STOP=1 -d postgres -U postgres"), passed(1)}, wantCalls: 2},
		{name: "cloud tokens have no password", values: `{"postgresql":{"mode":"internal"}}`, facts: `"readonlyPostgres":{"tokenAuth":true},`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, append(tt.responses, response{match: "kubectl*get secret nullify-postgresql*", out: string(secret)}))
			var values chartValues
			require.NoError(t, json.Unmarshal([]byte(`{"advanced":{"postgresql":{"databases":{"app":"nullify","vulnDatabase":"vuln_database"}}}}`), &values))
			require.NoError(t, json.Unmarshal([]byte(tt.values), &values))
			require.NoError(t, json.Unmarshal([]byte(`{"postgresHost":"nullify-postgresql",`+tt.facts+`"postgresPasswords":{"secret":"nullify-postgresql",`+items+`}}`), &values.facts))
			k := testKube()
			r := &report{table: true}

			checkRoleSignIns(t.Context(), k, &toolbox{k: k, pod: "nullify-toolbox-a1b2c3"}, &values, r)

			require.Equal(t, tt.want, r.results)
			require.Len(t, callsWith(t, calls, "--username="), tt.wantCalls)
			for _, call := range tt.wantHosts {
				require.Len(t, callsWith(t, calls, call), 1)
			}
			require.NotContains(t, fmt.Sprint(r.results, loggedCalls(t, calls)), "example-password")
		})
	}
}

// TestSignInSendsThePasswordOnTheInput checks that psql gets the password without
// its line end, as the Pods read it.
func TestSignInSendsThePasswordOnTheInput(t *testing.T) {
	fakeTools(t, nil)
	box := &toolbox{k: testKube(), pod: "nullify-toolbox-a1b2c3"}

	require.NoError(t, box.signIn(t.Context(), "nullify_app", "", "nullify", []byte("example-password\r\n")))

	sent, err := os.ReadFile(filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
	require.NoError(t, err)
	require.Equal(t, "example-password\nSELECT 1;", string(sent))
}

// TestHealthAndDoctorSignInAsTheRoles checks that both commands run the check.
func TestHealthAndDoctorSignInAsTheRoles(t *testing.T) {
	tests := []struct {
		name  string
		check func(context.Context, *kube, *chartValues, *report)
	}{
		{name: "health", check: checkToolboxHealth},
		{name: "doctor", check: checkInstalledDatabase},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret, err := json.Marshal(map[string]any{"data": encodeData(map[string][]byte{"app-password": []byte("example-password")})})
			require.NoError(t, err)
			calls := fakeTools(t, []response{
				{match: "kubectl*get deployment nullify-api*", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}],"containers":[{"name":"api","image":"api"}]}}}}`},
				{match: "kubectl*get secret nullify-postgresql*", out: string(secret)},
			})
			var values chartValues
			require.NoError(t, json.Unmarshal([]byte(`{"postgresPasswords":{"secret":"nullify-postgresql","items":{"app-password":"nullify_app"}}}`), &values.facts))

			tt.check(t.Context(), testKube(), &values, &report{table: true})

			require.Len(t, callsWith(t, calls, "--username=nullify_app"), 1)
		})
	}
}
