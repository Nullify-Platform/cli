package operator

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRestoreTargetStateCheckContent(t *testing.T) {
	app := func(tables int, ids ...string) databaseContent {
		return databaseContent{host: "db.test", database: "nullify", tables: tables, installIDs: ids}
	}
	vulns := databaseContent{host: "vuln.test", database: "vuln_database", tables: 12}
	for _, tt := range []struct {
		name     string
		state    restoreTargetState
		contents []databaseContent
		want     string
	}{
		{name: "empty databases of a new release", contents: []databaseContent{app(0)}},
		{name: "empty databases of a rehearsal", state: restoreTargetState{rehearsal: true}, contents: []databaseContent{app(0)}},
		{name: "the databases of this release", state: restoreTargetState{installed: true, installID: "install-a"}, contents: []databaseContent{app(300, "install-a"), vulns}},
		{name: "this release after a restore of another backup", state: restoreTargetState{installed: true, installID: "install-a"}, contents: []databaseContent{app(300, "install-b", "install-a")}},
		{name: "this release before its first licence", state: restoreTargetState{installed: true, installID: "install-a"}, contents: []databaseContent{app(300)}},
		{name: "a release on the databases of another installation", state: restoreTargetState{installed: true, installID: "install-a"}, contents: []databaseContent{app(300, "install-b")}, want: "--replace-installation install-b"},
		{name: "a new release never owns the install id of its backup", contents: []databaseContent{app(300, "install-a"), vulns}, want: "--replace-installation install-a"},
		{name: "data without an install id has the name of its server", contents: []databaseContent{app(0), vulns}, want: "--replace-installation vuln.test"},
		{name: "the typed installation covers every database", state: restoreTargetState{replaceInstallation: "install-a"}, contents: []databaseContent{app(300, "install-a"), vulns}},
		{name: "another typed name", state: restoreTargetState{replaceInstallation: "install-b"}, contents: []databaseContent{app(300, "install-a")}, want: "--replace-installation install-a"},
		{name: "a rehearsal never replaces data", state: restoreTargetState{rehearsal: true, replaceInstallation: "install-a"}, contents: []databaseContent{app(300, "install-a")}, want: "A rehearsal needs empty databases"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.state.checkContent(tt.contents)

			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrOtherInstallation)
			require.ErrorContains(t, err, tt.want)
			require.ErrorContains(t, err, "Nothing changed")
		})
	}
}

func TestParseDatabaseContent(t *testing.T) {
	tables, ids, err := parseDatabaseContent("312\ninstall-b\ninstall-a\n")
	require.NoError(t, err)
	require.Equal(t, 312, tables)
	require.Equal(t, []string{"install-b", "install-a"}, ids)

	for _, out := range []string{"", "\n", "connection lost"} {
		_, _, err := parseDatabaseContent(out)
		require.ErrorIs(t, err, ErrCommand, out)
	}
}

func splitDatabases() *chartValues {
	values := &chartValues{facts: chartFacts{PostgresHost: "app.test", Databases: []string{"nullify", "vuln_database", "temporal"}}}
	values.PostgreSQL.Mode, values.PostgreSQL.External.Host = "external", "app.test"
	values.PostgreSQL.External.Hosts.VulnDatabase, values.PostgreSQL.External.Hosts.Temporal = "vuln.test", "APP.test."
	values.PostgreSQL.External.Hosts.Runtime = "runtime.test"
	databases := &values.Advanced.PostgreSQL.Databases
	databases.App, databases.VulnDatabase, databases.Temporal = "nullify", "vuln_database", "temporal"
	return values
}

func TestDatabaseServersOfSplitHosts(t *testing.T) {
	require.Equal(t, []databaseServer{
		{databases: []string{"nullify", "temporal"}},
		{host: "vuln.test", databases: []string{"vuln_database"}},
		{host: "runtime.test", databases: []string{"nullify"}},
	}, databaseServers(splitDatabases()))

	k := testKube()
	k.context = "prod"
	require.Equal(t, "Target: cluster context prod, namespace nullify, databases nullify, temporal on app.test; vuln_database on vuln.test; nullify on runtime.test", databaseTarget(k, splitDatabases()))
}

func TestCheckRehearsal(t *testing.T) {
	copied := func() *chartValues {
		values := splitDatabases()
		values.PostgreSQL.External.Host, values.facts.PostgresHost = "copy.test", "copy.test"
		values.PostgreSQL.External.Hosts.VulnDatabase, values.PostgreSQL.External.Hosts.Temporal, values.PostgreSQL.External.Hosts.Runtime = "", "", ""
		return values
	}
	store := func(values *chartValues, endpoint, bucket string) *chartValues {
		values.ObjectStore.Mode = "external"
		values.facts.Blob.Endpoint, values.facts.Blob.Buckets = endpoint, map[string]string{"sast": bucket}
		return values
	}
	backup := store(splitDatabases(), "https://s3.example.com", "nullify-sast")
	backup.Advanced.Backup.Enabled, backup.Advanced.Backup.Bucket = true, "nullify-backups"

	require.NoError(t, checkRehearsal(store(copied(), "https://s3.example.com", "copy-sast"), backup))
	require.NoError(t, checkRehearsal(store(copied(), "https://minio.test", "nullify-sast"), backup))

	partly := copied()
	partly.PostgreSQL.External.Hosts.VulnDatabase = "vuln.test"
	require.ErrorContains(t, checkRehearsal(partly, backup), "the database server vuln.test of the backup")
	require.ErrorContains(t, checkRehearsal(store(copied(), "https://s3.example.com", "nullify-sast"), backup), "bucket nullify-sast of the backup")

	scheduled := store(copied(), "https://minio.test", "nullify-sast")
	scheduled.Advanced.Backup = backup.Advanced.Backup
	require.ErrorContains(t, checkRehearsal(scheduled, backup), "scheduled backups to bucket nullify-backups")
}

// TestRestoreRefusesTheDatabasesOfAnotherInstallation runs restore --apply on
// a new cluster with the production address in the backup.
func TestRestoreRefusesTheDatabasesOfAnotherInstallation(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	for _, tt := range []struct {
		name     string
		sessions string
		args     []string
		want     string
	}{
		{name: "a session of the other installation", sessions: "api on database nullify (pid 7, user nullify_app)\n", args: []string{"--replace-installation", "install-a"}, want: "No flag skips this"},
		{name: "the data of the other installation", sessions: "", want: "--replace-installation install-a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*--dry-run=client*", out: plannedRestore},
				{match: "kubectl*exec*--dbname=postgres*", out: tt.sessions + "\n", next: "nullify\n"},
				{match: "kubectl*exec*--dbname=nullify*", out: "300\ninstall-a\n"},
			})

			_, stderr, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--confirm-release", "nullify", "--apply", "--kube-context", "new", "--chart", "/chart"}, tt.args...)...)

			require.ErrorIs(t, err, ErrOtherInstallation)
			require.ErrorContains(t, err, tt.want)
			require.Contains(t, stderr, "Target: cluster context new, namespace nullify, databases nullify on db.test")
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.NotContains(t, log, " create ")
			require.NotContains(t, log, "lease")
			require.NotContains(t, log, "--timeout 45m")
			require.Contains(t, log, "delete pod nullify-preflight-")
		})
	}
}

func TestRestoreTakesValuesFilesOnlyForARehearsal(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: plannedRestore}})
	args := []string{"restore", "--from", dir, "--secrets-key", key, "--kube-context", "new", "--chart", "/chart", "-f", "copy.yaml"}

	_, _, err := runSelfhosted(t, Options{}, args...)
	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--rehearsal")

	_, _, err = runSelfhosted(t, Options{}, append(args, "--rehearsal")...)
	require.ErrorIs(t, err, ErrOtherInstallation)
	require.ErrorContains(t, err, "the database server db.test of the backup")
}

func TestRestorePreviewChecksTheKeyAndTheFiles(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	_, wrongKey := backupFixture(t)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: plannedRestore}})
	args := []string{"restore", "--from", dir, "--kube-context", "new", "--chart", "/chart"}

	out, _, err := runSelfhosted(t, Options{}, append(args, "--secrets-key", key)...)
	require.NoError(t, err)
	require.Contains(t, out, "databases nullify on db.test")

	_, _, err = runSelfhosted(t, Options{}, append(args, "--secrets-key", wrongKey)...)
	require.ErrorContains(t, err, "decrypt")
}

func secretJSON(name, key, value string) string {
	return `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"` + name + `"},"data":{"` + key + `":"` + base64.StdEncoding.EncodeToString([]byte(value)) + `"}}`
}

func TestSaveReplacedSecretNeverOverwritesACopy(t *testing.T) {
	const key = "integrations-encryption-key"
	var fromBackup savedSecret
	require.NoError(t, json.Unmarshal([]byte(secretJSON("nullify-generated", key, "backup")), &fromBackup))
	for _, tt := range []struct {
		name, current, earlier string
		want                   string
		wantCreate             bool
	}{
		{name: "the first restore", current: "now", want: "^nullify-generated-before-restore$", wantCreate: true},
		{name: "a second run finds the keys of the backup", current: "backup", earlier: "now", want: "^$"},
		{name: "a copy with the same data", current: "now", earlier: "now", want: "^nullify-generated-before-restore$"},
		{name: "a copy of an earlier restore", current: "now", earlier: "older", want: "^nullify-generated-[0-9]{14}-before-restore$", wantCreate: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			responses := []response{{match: "kubectl*get secret nullify-generated -o json", out: secretJSON("nullify-generated", key, tt.current)}}
			if tt.earlier != "" {
				responses = append(responses, response{match: "kubectl*get secret nullify-generated-before-restore*", out: secretJSON("nullify-generated-before-restore", key, tt.earlier)})
			}
			calls := fakeTools(t, responses)

			saved, err := saveReplacedSecret(t.Context(), testKube(), fromBackup)

			require.NoError(t, err)
			require.Regexp(t, tt.want, saved)
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantCreate, strings.Contains(log, " create -f -"))
			require.NotContains(t, log, "apply")
			require.NotContains(t, log, "replace -f")
		})
	}
}

func TestPutBackSecrets(t *testing.T) {
	saved := map[string]string{"nullify-generated": "nullify-generated-before-restore"}
	for _, tt := range []struct {
		name string
		j    journal
		want bool
	}{
		{name: "a restore that replaced no Secret"},
		{name: "a restore that stopped before the databases", j: journal{SavedSecrets: saved}, want: true},
		{name: "a restore that started to load the databases", j: journal{SavedSecrets: saved, LoadStarted: true}},
		{name: "a restore that loaded the databases", j: journal{SavedSecrets: saved, Steps: []journalStep{{Name: stepRestore, State: stepDone}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get secret nullify-generated-before-restore*", out: secretJSON("nullify-generated-before-restore", "k", "before")},
				{match: "kubectl*get secret nullify-generated *", out: secretJSON("nullify-generated", "k", "backup")},
			})

			require.NoError(t, putBackSecrets(t.Context(), testKube(), &tt.j))

			log := loggedCalls(t, calls)
			if !tt.want {
				require.Empty(t, log)
				return
			}
			require.Len(t, log, 3)
			require.JSONEq(t, secretJSON("nullify-generated", "k", "before"), string(callInput(t, calls, 3)))
			require.Empty(t, tt.j.SavedSecrets)
		})
	}
}

func TestMaintenanceOffRefusesKeysThatMayNotFitTheData(t *testing.T) {
	j := journal{Operation: operationRestore, Holder: "me@host/run-1", State: journalFailed, LoadStarted: true, SavedSecrets: map[string]string{"nullify-generated": "nullify-generated-before-restore"},
		Steps: []journalStep{{Name: stepSecrets, State: stepDone}, {Name: stepRestore, State: stepFailed}}}
	calls := fakeToolsWithInput(t, []response{{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, j)}})

	err := maintenanceOff(t.Context(), testKube(), "45m", true)

	require.ErrorIs(t, err, ErrUnfinishedJournal)
	require.ErrorContains(t, err, "restore command again")
	require.ErrorContains(t, err, "nullify-generated-before-restore")
	requireNoWrites(t, calls)
}

func TestCheckNoForeignSessions(t *testing.T) {
	values := splitDatabases()
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	t.Run("the sessions of the stopped workloads end", func(t *testing.T) {
		calls := fakeTools(t, []response{
			{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
			{match: "kubectl*exec*--dbname=nullify", out: "api on database nullify\n", next: "\n"},
		})

		require.NoError(t, checkNoForeignSessions(t.Context(), testKube(), values))

		log := strings.Join(loggedCalls(t, calls), "\n")
		require.Contains(t, log, "-v databases=nullify -v")
		require.Contains(t, log, "--dbname=vuln_database --host=vuln.test")
		require.Contains(t, log, "--dbname=nullify --host=runtime.test")
	})
	t.Run("an internal database has no other installation", func(t *testing.T) {
		calls := fakeTools(t, nil)
		require.NoError(t, checkNoForeignSessions(t.Context(), testKube(), &chartValues{facts: chartFacts{Databases: []string{"nullify"}}}))
		require.Empty(t, loggedCalls(t, calls))
	})
}

func TestCheckHelmNotPendingOnTheFirstInstall(t *testing.T) {
	fakeTools(t, []response{{match: "helm*status*", out: `{"version":1,"info":{"status":"pending-install"}}`}})

	err := checkHelmNotPending(t.Context(), testKube())

	require.ErrorIs(t, err, ErrHelmPending)
	require.ErrorContains(t, err, "helm uninstall nullify")
	require.NotContains(t, err.Error(), "rollback")
}
