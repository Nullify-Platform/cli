package operator

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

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
		{name: "empty databases of a new install", state: restoreTargetState{install: true}, contents: []databaseContent{app(0)}},
		{name: "a new install on the data of another installation", state: restoreTargetState{install: true}, contents: []databaseContent{app(300, "install-a"), vulns},
			want: "restore --from <backup> --secrets-only"},
		{name: "a new install over the data of the typed installation", state: restoreTargetState{install: true, replaceInstallation: "install-a"}, contents: []databaseContent{app(300, "install-a"), vulns}},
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

func TestRehearsalRefusesThePostgreSQLArchiveOfTheBackup(t *testing.T) {
	archive := func(mode, path string) *chartValues {
		values := &chartValues{}
		values.PostgreSQL.Mode, values.PostgreSQL.CloudNativePG.Backup.DestinationPath = mode, path
		return values
	}
	backup := archive("cloudnativepg", "s3://wal/nullify")

	for _, path := range []string{"s3://wal/nullify", "s3://wal/nullify/"} {
		err := checkRehearsal(archive("cloudnativepg", path), backup)
		require.ErrorIs(t, err, ErrOtherInstallation)
		require.ErrorContains(t, err, "PostgreSQL archive to s3://wal/nullify of the backup")
	}

	require.NoError(t, checkRehearsal(archive("cloudnativepg", "s3://wal/copy"), backup))
	require.NoError(t, checkRehearsal(archive("cloudnativepg", ""), backup))
	require.NoError(t, checkRehearsal(archive("internal", "s3://wal/nullify"), backup))
}

func TestSharedBackupWarning(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode = "cloudnativepg"
	values.Advanced.Backup.Bucket = "nullify-backups"
	require.Empty(t, sharedBackupWarning(testKube(), values, "nullify-pg-2"))

	values.Advanced.Backup.Enabled = true
	values.PostgreSQL.CloudNativePG.Backup.DestinationPath = "s3://wal/nullify"
	warning := sharedBackupWarning(testKube(), values, "nullify-pg-2")
	require.Contains(t, warning, "scheduled backups to bucket nullify-backups")
	require.Contains(t, warning, "new folder nullify-pg-2 of s3://wal/nullify")
	require.Contains(t, warning, "--rehearsal")
}

// TestRestorePreviewWarnsAboutSharedBackupStores runs the preview of a plain
// restore on a cluster that does not have the release.
func TestRestorePreviewWarnsAboutSharedBackupStores(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	withBackup := strings.Replace(plannedRestore, `"observability":`, `"advanced":{"backup":{"enabled":true,"bucket":"nullify-backups"}},"observability":`, 1)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: withBackup}})

	out, _, err := runSelfhosted(t, Options{}, "restore", "--from", dir, "--secrets-key", key, "--kube-context", "new", "--chart", "/chart")

	require.NoError(t, err)
	require.Contains(t, out, "WARNING: release nullify is not on this cluster")
	require.Contains(t, out, "bucket nullify-backups")
}

// TestRestoreNamesTheObjectsToMakeFirst restores a backup whose values name
// objects of the operator into an empty namespace. The release reads all of them
// but the password of the mail server and the certificate of the Ingress.
func TestRestoreNamesTheObjectsToMakeFirst(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	const workloads = `---\nkind: Secret\nmetadata: {name: rendered}\n---\nkind: Deployment\nmetadata: {name: nullify-dex}\nspec: {template: {spec: {imagePullSecrets: [{name: my-registry}], ` +
		`initContainers: [{name: wait, env: [{name: A, valueFrom: {secretKeyRef: {name: rendered, key: a}}}]}], containers: [{name: dex, envFrom: [{secretRef: {name: sign-in}}, {configMapRef: {name: nullify-config}}]}], ` +
		`volumes: [{name: s, projected: {sources: [{secret: {name: chat, items: [{key: signing-secret, path: a}]}}, {secret: {name: chat}}, {configMap: {name: private-ca}}]}}, {name: k, configMap: {name: catalog, items: [{key: keys.json, path: a}]}}]}}}\n` +
		`---\nkind: CronJob\nmetadata: {name: nullify-sync}\nspec: {jobTemplate: {spec: {template: {spec: {containers: [{name: sync, env: [{name: L, valueFrom: {secretKeyRef: {name: late, key: a, optional: true}}}]}], ` +
		`volumes: [{name: s, secret: {secretName: store}}]}}}}}\n` +
		`---\nkind: Job\nmetadata: {name: other, namespace: elsewhere}\nspec: {template: {spec: {containers: [{name: a, envFrom: [{secretRef: {name: far}}]}]}}}\n","hooks":`
	const names = `"identity":{"mode":"dex","dex":{"connectorSecret":"sign-in","connectors":[{"type":"oidc","config":{"clientID":"$IDP_ID","clientSecret":"${IDP_SECRET}","scopes":["openid"]}}]}},"tls":{"mode":"secret","secretName":"site"},"advanced":{"trust":{"caConfigMap":"private-ca"},"images":{"pullSecrets":[{"name":"my-registry"}]},` +
		`"email":{"mode":"off","smtp":{"passwordSecret":"mail"}},"integrations":{"slack":{"existingSecret":"chat"}},"envSecrets":["late","far","rendered","store"],"temporal":{"external":{"tls":{"caConfigMap":"catalog"}}}},"license":{"existingSecret":"my-licence"},"observability":`
	planned := strings.NewReplacer(`","hooks":`, workloads, `"observability":`, names).Replace(plannedRestore)
	steps := []string{
		"secret sign-in (identity.dex.connectorSecret): kubectl --context new --namespace nullify create secret generic sign-in --from-file=IDP_ID=<(printf %s \"$(cat <file with the value>)\") --from-file=IDP_SECRET=<(printf %s \"$(cat <file with the value>)\")\n",
		"configmap private-ca (advanced.trust.caConfigMap): kubectl --context new --namespace nullify create configmap private-ca --from-file=ca.crt=<ca.pem>",
		"secret my-registry (advanced.images.pullSecrets[0]): kubectl --context new --namespace nullify create secret docker-registry my-registry ",
		"secret chat (advanced.integrations.slack.existingSecret): kubectl --context new --namespace nullify create secret generic chat --from-file=signing-secret=<(printf %s \"$(cat <file with the value>)\"). These are only the keys that the release names",
		"configmap catalog (advanced.temporal.external.tls.caConfigMap): kubectl --context new --namespace nullify create configmap catalog --from-file=keys.json=<file>",
	}
	others := []string{" site ", " mail ", " late ", " far ", " rendered ", " nullify-config ", " store ", " my-licence "}
	const managedPull = `"images":{"pullCredentials":{"enabled":true,"secretName":"my-registry"},`
	apply := []string{"--apply", "--confirm-release", testConfirmation}
	forbidden := response{exit: 1, stderr: `Error from server (Forbidden): secrets "sign-in" is forbidden: User "me" cannot get resource "secrets"`}
	for _, tt := range []struct {
		name     string
		args     []string
		edit     []string
		secret   response
		others   string
		want     []string
		notWant  []string
		wantIs   error
		wantExit int
	}{
		{name: "the preview", want: append(slices.Clone(steps), "dry run"), notWant: others},
		{name: "the preview, all there", secret: response{out: "secret/sign-in"}, others: "secret/there", want: []string{"dry run"}, notWant: []string{"Make them first"}},
		{name: "the preview, a Secret that this account cannot read", secret: forbidden, want: []string{"dry run", steps[1], steps[2], steps[3], "cannot read every object"}, notWant: []string{"secret sign-in ("}},
		{name: "the preview, managed pull credentials without a licence", edit: []string{`"images":{`, managedPull}, want: []string{"secret my-licence (license.existingSecret): add --license <license.json> to this command"}, notWant: []string{"secret my-registry ("}},
		{name: "the preview, managed pull credentials without a licence of the default name", edit: []string{`"images":{`, managedPull, "my-licence", ""}, want: []string{"secret nullify-license (license.existingSecret): add --license <license.json> to this command"}},
		{name: "the preview, a $ inside a value of a connector", edit: []string{`"$IDP_ID"`, `"pa$word"`}, want: []string{"sign-in --from-file=IDP_SECRET=<(printf %s \"$(cat <file with the value>)\"). These are only the keys"}, notWant: []string{"word="}},
		{name: "the preview, connectors that name no key", edit: []string{`"$IDP_ID"`, `"a"`, `"${IDP_SECRET}"`, `"b"`}, want: []string{"create secret generic sign-in --from-file=<key>=<file with the value>. The keys are the variables that the sign-in connectors read"}},
		{name: "the preview, a Secret that the release only reads as a whole", edit: []string{`"tls":{"mode":"secret"`, `"github":{"existingSecret":"app"},"tls":{"mode":"secret"`, "metadata: {name: other, namespace: elsewhere}", "metadata: {name: other}", "{name: far}", "{name: app}"}, want: []string{"secret app (github.existingSecret): kubectl --context new --namespace nullify create secret generic app --from-file=private-key="}},
		{name: "apply", args: apply, want: append(slices.Clone(steps), "Nothing changed"), notWant: append(slices.Clone(others), "Target:"), wantIs: ErrRestoreNeeds, wantExit: ExitNeedsPerson},
		{name: "apply, a Secret that this account cannot read", args: apply, secret: forbidden, want: []string{"read secret sign-in of identity.dex.connectorSecret", "Nothing changed"}, wantIs: ErrCommand, wantExit: ExitFailed},
		{name: "apply, the cluster does not answer", args: apply, secret: response{exit: 1, stderr: kubectlDown}, want: []string{"Nothing changed"}, wantIs: ErrClusterUnreachable, wantExit: ExitUnreachable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.secret.match = "kubectl*get secret sign-in *--output=name*"
			calls := fakeToolsWithInput(t, []response{
				tt.secret,
				{match: "kubectl*get secret *--output=name*", out: tt.others},
				{match: "kubectl*get configmap *--output=name*", out: tt.others},
				{match: "helm*list*", out: "[]"},
				{match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*--dry-run=client*", out: strings.NewReplacer(tt.edit...).Replace(planned)},
			})

			stdout, stderr, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--kube-context", "new", "--chart", "/chart"}, tt.args...)...)

			text := stdout + stderr + fmt.Sprint(err)
			require.ErrorIs(t, err, tt.wantIs, text)
			require.Equal(t, tt.wantExit, exitCode(err), text)
			for _, want := range tt.want {
				require.Contains(t, text, want)
			}
			for _, notWant := range tt.notWant {
				require.NotContains(t, text, notWant)
			}
			requireNoWrites(t, calls)
		})
	}
}

func TestRestorePreviewNamesTheRuntimeServerThatTheBackupLeavesOut(t *testing.T) {
	testHome(t)
	dir, key := backupFixture(t)
	split := strings.Replace(plannedRestore, `"postgresql":{"mode":"external"}`, `"postgresql":{"mode":"external","external":{"host":"db.test","hosts":{"runtime":"runtime.test"}}}`, 1)
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"}, {match: "helm*--dry-run=client*", out: split}})

	out, _, err := runSelfhosted(t, Options{}, "restore", "--from", dir, "--secrets-key", key, "--kube-context", "new", "--chart", "/chart")

	require.NoError(t, err)
	require.Contains(t, out, "note: the backup does not hold the runtime database of its installation, and this restore uses the one on runtime.test (postgresql.external.hosts.runtime)")
	require.Contains(t, out, "load the table runtime_params of the dump of the old runtime database into it when the migration Job of this restore is complete")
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

			_, stderr, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--confirm-release", testConfirmation, "--apply", "--kube-context", "new", "--chart", "/chart"}, tt.args...)...)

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

// TestRehearsalPreviewChecksTheValuesAgainstTheLicence gives the preview values
// files that change what the licence decides.
func TestRehearsalPreviewChecksTheValuesAgainstTheLicence(t *testing.T) {
	const (
		licensed = `"billing":{"mode":"remote","cloud":{"region":"eu","url":""}},"ai":{"mode":"nullifyGateway"}`
		offline  = `"billing":{"mode":"","cloud":{"region":"eu","url":""}},"ai":{"mode":"nullifyGateway"}`
	)
	plan := func(postgres, settings string) string {
		planned := strings.Replace(plannedRestore, `"postgresql":{"mode":"external"}`, `"postgresql":{"mode":"`+postgres+`"}`, 1)
		return strings.Replace(planned, `"objectStore":{"mode":"external"}`, `"objectStore":{"mode":"internal"},`+settings, 1)
	}
	license := []string{"--license", writeLicenseFile(t, euGatewayLicense)}
	tests := []struct {
		name    string
		backup  string
		copied  string
		license []string
		wantErr error
		want    string
	}{
		{name: "files that change the billing mode", backup: licensed, copied: offline, license: license, wantErr: ErrLicenseConflict, want: `billing.mode (the licence decides "remote")`},
		{name: "files that change no licence setting", backup: licensed, copied: licensed, license: license, want: "%!s(<nil>)"},
		{name: "a setting that differs in the backup too", backup: offline, copied: offline, license: license, want: "%!s(<nil>)"},
		{name: "no licence to compare with", backup: licensed, copied: offline, want: "%!s(<nil>)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			dir, key := backupFixture(t)
			fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "helm*show chart*", out: "version: 1.2.0\n"},
				{match: "helm*copy.yaml*--dry-run=client*", out: plan("internal", tt.copied)}, {match: "helm*--dry-run=client*", out: plan("external", tt.backup)}})

			_, _, err := runSelfhosted(t, Options{}, append([]string{"restore", "--from", dir, "--secrets-key", key, "--kube-context", "new", "--chart", "/chart", "--rehearsal", "-f", "copy.yaml"}, tt.license...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprintf("%s", err), tt.want)
		})
	}
}

// TestRestoreAsksTheInstalledDatabasesWhetherTheDumpsFit checks an external
// database of an installed release before the restore stops anything.
func TestRestoreAsksTheInstalledDatabasesWhetherTheDumpsFit(t *testing.T) {
	const problem = "role owner (missing) owns objects of the dump, and app cannot act as it"
	tests := []struct {
		name    string
		answer  string
		loaded  []string
		wantErr error
		want    string
	}{
		{name: "the dump fits", answer: "17\n", loaded: []string{"nullify"}, want: "%!s(<nil>)"},
		{name: "the server does not have the owner of the tables", answer: "17\n" + problem + "\n", loaded: []string{"nullify"}, wantErr: ErrBackupNotFit, want: problem + ". Nothing changed"},
		{name: "a restore that keeps the databases", answer: "17\n" + problem + "\n", want: "%!s(<nil>)"},
		{name: "a database that the restore makes", answer: "17\n" + problem + "\n", loaded: []string{"billing"}, want: "%!s(<nil>)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, _ := backupFixture(t)
			fakeTools(t, []response{
				{match: "kubectl*get deployment *", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
				{match: "kubectl*get secret *", out: secretWith("nullify-generated", "install-id", "install-a")},
				{match: "kubectl*exec*-v owners=*", out: tt.answer},
				{match: "kubectl*exec*pg_restore --list*", out: tocAnswer(dumpTOCFixture, 0)},
				{match: "kubectl*exec*--dbname=postgres*", out: "\n", next: "nullify\n"},
				{match: "kubectl*exec*--dbname=nullify*", out: "300\ninstall-a\n"},
			})
			values := &chartValues{facts: chartFacts{PostgresHost: "db.test", Databases: []string{"nullify"}}}
			values.PostgreSQL.Mode, values.PostgreSQL.External.Host = "external", "db.test"
			values.Advanced.PostgreSQL.Databases.App = "nullify"

			err := checkRestoreDatabases(t.Context(), testKube(), values, restoreOptions{from: dir}, true, nil, nil, tt.loaded)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, fmt.Sprintf("%s", err), tt.want)
		})
	}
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
				{match: "kubectl*get secret nullify-generated-before-restore*", out: secretWith("nullify-generated-before-restore", "k", "before")},
				{match: "kubectl*get secret nullify-generated *", out: secretWith("nullify-generated", "k", "backup")},
			})

			require.NoError(t, putBackSecrets(t.Context(), testKube(), &tt.j))

			log := loggedCalls(t, calls)
			if !tt.want {
				require.Empty(t, log)
				return
			}
			require.Len(t, log, 3)
			require.JSONEq(t, secretWith("nullify-generated", "k", "before"), string(callInput(t, calls, 3)))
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

// TestAFailedRestoreNamesOnlyCommandsThatWork checks the error of a restore that
// stopped while it loaded the databases, and the status after it.
func TestAFailedRestoreNamesOnlyCommandsThatWork(t *testing.T) {
	const holder = "me@host/run-1"
	tests := []struct {
		name  string
		saved map[string]string
		want  []string
	}{
		{name: "no replaced Secret", want: []string{restoreAgain, startAgain}},
		{name: "maintenance off refuses replaced Secrets", saved: map[string]string{"nullify-generated": "nullify-generated-before-restore"}, want: []string{restoreAgain}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			t.Setenv("K8S_CONTEXT", "prod")
			c := newUpgradeCluster(t, "", "")
			c.set(t, "lease", leaseJSON(t, holder, time.Now()))
			j := &journal{Operation: operationRestore, Holder: holder, BackupDir: "/backup", State: journalRunning, LoadStarted: true, SavedSecrets: tt.saved}

			err := finishRestore(t.Context(), testKube(), j, ErrCommand)

			require.ErrorIs(t, err, ErrCommand)
			require.Equal(t, tt.want, printedStep.FindAllString(err.Error(), -1))
			require.Equal(t, tt.want, printedStep.FindAllString(j.nextStep(testKube()), -1))
		})
	}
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

func TestCheckBackupTracksLicense(t *testing.T) {
	const (
		kctl         = "kubectl --namespace nullify "
		apiTemplate  = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
		withTable    = ";\n210; 1259 16385 TABLE public billing_license_state owner\n215; 1259 16390 TABLE public findings owner\n"
		withBoth     = withTable + "216; 1259 16395 TABLE public billing_license_credit_use owner\n"
		both         = "billing_license_state\nbilling_license_credit_use\n"
		withoutTable = ";\n215; 1259 16390 TABLE public findings owner\n"
	)
	tests := []struct {
		name      string
		databases []string
		current   string
		toc       string
		merge     string
		wantErr   error
	}{
		{name: "a backup without the tables into a database with them", databases: []string{"appdb"}, current: both, toc: withoutTable, merge: "MERGE;", wantErr: ErrInvalidBackup},
		{name: "a backup without the counted use", databases: []string{"appdb"}, current: both, toc: withTable, merge: "MERGE;", wantErr: ErrInvalidBackup},
		{name: "a backup with both tables", databases: []string{"appdb"}, current: both, toc: withBoth, merge: "MERGE;"},
		{name: "a database without the tables", databases: []string{"appdb"}, toc: withoutTable},
		{name: "a backup without the app database", databases: []string{"temporal"}, current: both, toc: withoutTable},
		{name: "a chart that does not say how to keep the tables", databases: []string{"appdb"}, current: both, toc: withBoth, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: kctl + "get deployment *", out: apiTemplate},
				{match: kctl + "exec * psql -XAtqc " + licenseTrackingSQL + " --dbname=appdb", out: tt.current},
				{match: kctl + "exec * pg_restore --list *", out: tocAnswer(tt.toc, 0)},
			})
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
			values := &chartValues{}
			values.Advanced.PostgreSQL.Databases.App = "appdb"
			values.facts.LicenseStateSQL.Keep, values.facts.LicenseStateSQL.Merge = "KEEP;", tt.merge
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "appdb.dump"), []byte("dump"), 0o600))

			err := checkBackupTracksLicense(t.Context(), k, values, dir, tt.databases)

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// TestNewKeysRefuseTheDatabasesOfAnotherInstallation runs the commands that
// make the install keys on external databases with the data of another
// installation, before and after license request made the install id.
func TestNewKeysRefuseTheDatabasesOfAnotherInstallation(t *testing.T) {
	onlyID := `{"metadata":{"name":"nullify-generated"},"data":{"install-id":"aW5zdGFsbC1h"}}`
	secretsInit := []string{"--kube-context", "prod", "secrets", "init", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml"}
	install := []string{"--kube-context", "prod", "install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight"}
	replace := []string{"--replace-installation", "install-b"}
	tests := []struct {
		name    string
		keys    string
		args    []string
		wantErr error
		writes  bool
	}{
		{name: "secrets init: no install keys Secret", args: secretsInit, wantErr: ErrOtherInstallation},
		{name: "secrets init: a Secret with only the install id", keys: onlyID, args: secretsInit, wantErr: ErrOtherInstallation},
		{name: "secrets init: --replace-installation accepts it", keys: onlyID, args: slices.Concat(secretsInit, replace), writes: true},
		{name: "install: no install keys Secret", args: install, wantErr: ErrOtherInstallation},
		{name: "install: a Secret with only the install id", keys: onlyID, args: install, wantErr: ErrOtherInstallation},
		{name: "install: --replace-installation goes on to helm install", keys: onlyID, args: slices.Concat(install, replace), wantErr: ErrCommand, writes: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*get manifest*", exit: 1, stderr: "Error: release: not found"},
				{match: "helm*--dry-run=client*", out: plannedRestore},
				{match: "helm*install nullify*", exit: 1, stderr: "the test stops here"},
				{match: "kubectl*get secret nullify-generated*", out: tt.keys},
				{match: "kubectl*exec * --dbname=postgres", out: "", next: "nullify\n"},
				{match: "kubectl*exec * --dbname=nullify", out: "312\ninstall-b\n"},
			})
			root, _ := commandRoot(t, tt.args...)

			err := root.Execute()

			require.ErrorIs(t, err, tt.wantErr)
			input := allInput(t, filepath.Dir(calls))
			written := string(input) + strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.writes, regexp.MustCompile("integrations-encryption-key|patch secret nullify-generated").MatchString(written))
		})
	}
}

// TestDoctorFixChecksTheDatabasesBeforeNewKeys proves that doctor --fix --apply
// makes no install keys over the data of another installation.
func TestDoctorFixChecksTheDatabasesBeforeNewKeys(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
		writes  bool
	}{
		{name: "the data of another installation", content: "312\ninstall-b\n", wantErr: ErrOtherInstallation},
		{name: "empty databases", content: "0\n", writes: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*get manifest*", exit: 1, stderr: "Error: release: not found"},
				{match: "helm*--dry-run=client*", out: plannedRestore},
				{match: "kubectl*exec * --dbname=postgres", out: "", next: "nullify\n"},
				{match: "kubectl*exec * --dbname=nullify", out: tt.content},
			})
			k := testKube()
			s := &settings{chart: "/chart", values: []string{"/tmp/values.yaml"}}
			values, err := plannedRelease(t.Context(), k, s.releaseOptions(releaseOptions{}, chartSource{ref: s.chart}), false)
			require.NoError(t, err)
			r := &report{table: true}
			checkSecretPlans(t.Context(), k, values, r)

			_, err = s.doctorFixes(t.Context(), k, values, r, true)

			require.ErrorIs(t, err, tt.wantErr)
			input := allInput(t, filepath.Dir(calls))
			require.Equal(t, tt.writes, strings.Contains(string(input), "integrations-encryption-key"))
		})
	}
}

// TestPodReferencesNameTheCommandOfEachSecret proves that the first secrets init
// on an external PostgreSQL says how to make the image pull Secret and the
// Secret with the role passwords.
func TestPodReferencesNameTheCommandOfEachSecret(t *testing.T) {
	tests := []struct {
		name   string
		values string
		want   string
	}{
		{name: "the pull credential of the licence", values: `{"advanced":{"images":{"pullCredentials":{"enabled":true,"tokenServiceURL":"https://token.example.com"}}}}`,
			want: "nullify selfhosted license pull-secret --license-file nullify-license.json --token-service-url https://token.example.com --secret nullify-registry --apply"},
		{name: "a registry of the customer", values: `{"advanced":{"images":{"pullSecrets":[{"name":"nullify-registry"}]}}}`,
			want: "kubectl --context prod --namespace nullify create secret docker-registry nullify-registry"},
		{name: "a Secret that the values do not name", values: `{}`, want: "needs secret/nullify-registry"},
		{name: "the role passwords of the databases", values: `{}`,
			want: ". Make Secret db-passwords with kubectl --context prod --namespace nullify create secret generic db-passwords --from-file=app-password=<(printf %s \"$(cat <file with the value>)\") --from-file=owner-password=<(printf %s \"$(cat <file with the value>)\") (in bash or zsh"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, nil)
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			pod := mustMap(t, `{"spec":{"imagePullSecrets":[{"name":"nullify-registry"}],
				"volumes":[{"name":"postgres-passwords","secret":{"secretName":"db-passwords","items":[{"key":"app-password","path":"nullify_app"}]}}],
				"containers":[{"env":[{"name":"PGPASSWORD","valueFrom":{"secretKeyRef":{"name":"db-passwords","key":"owner-password"}}}]}]}}`)

			err = checkPodReferences(t.Context(), testKube(), values, pod, nil)

			require.ErrorIs(t, err, ErrReleaseMissing)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

// TestInstallRefusesTheDatabasesOfAnotherInstallation installs a release on
// external databases that hold the data of another installation. The install
// stops before it makes the install keys or runs helm. With the master user of
// a bootstrap, which the roles of the release do not exist for yet, the CLI
// asks the databases as the master user, with the password on stdin.
func TestInstallRefusesTheDatabasesOfAnotherInstallation(t *testing.T) {
	masterSecret := `{"data":{"username":"` + base64.StdEncoding.EncodeToString([]byte("admin")) + `","password":"` + base64.StdEncoding.EncodeToString([]byte("master-pw")) + `"}}`
	withBootstrap := strings.Replace(plannedRestore, `"postgresql":{"mode":"external"}`, `"postgresql":{"mode":"external","external":{"bootstrap":{"masterSecret":"pg-master"}}}`, 1)
	tests := []struct {
		name         string
		planned      string
		masterSecret string
		wantPsql     string
		wantInput    string
	}{
		{name: "as the roles of the release", planned: plannedRestore,
			wantPsql: "-c toolbox -- psql -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles= --dbname=postgres", wantInput: "SELECT"},
		{name: "as the master user of the bootstrap", planned: withBootstrap, masterSecret: masterSecret,
			wantPsql:  "-c toolbox -- sh -c " + masterPsql + " sh --username=admin -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles=postgres --dbname=postgres",
			wantInput: "master-pw\nSELECT"},
		{name: "as the master user, to the database of the bootstrap", planned: strings.Replace(withBootstrap, `"masterSecret":"pg-master"`, `"masterSecret":"pg-master","database":"rdsadmin_db"`, 1), masterSecret: masterSecret,
			wantPsql:  "-c toolbox -- sh -c " + masterPsql + " sh --username=admin -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles=postgres --dbname=rdsadmin_db",
			wantInput: "master-pw\nSELECT"},
		{name: "as the roles of the release when the master Secret is gone", planned: withBootstrap,
			wantPsql: "-c toolbox -- psql -XAtq -v ON_ERROR_STOP=1 -v databases=nullify -v roles= --dbname=postgres", wantInput: "SELECT"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*--dry-run=client*", out: tt.planned},
				{match: "kubectl*get secret pg-master *", out: tt.masterSecret},
				{match: "kubectl*exec * --dbname=postgres", out: "", next: "nullify\n"},
				{match: "kubectl*exec * --dbname=rdsadmin_db", out: "", next: "nullify\n"},
				{match: "kubectl*exec * --dbname=nullify", out: "312\ninstall-b\n"},
			})
			root, _ := commandRoot(t, "--kube-context", "prod", "install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight")

			err := root.Execute()

			require.ErrorIs(t, err, ErrOtherInstallation)
			require.ErrorContains(t, err, "restore --from <backup> --secrets-only")
			got := loggedCalls(t, calls)
			sessions := slices.IndexFunc(got, func(call string) bool { return strings.Contains(call, " exec ") })
			require.Contains(t, got[sessions], tt.wantPsql)
			require.True(t, strings.HasPrefix(string(callInput(t, calls, sessions+1)), tt.wantInput))
			require.NotContains(t, strings.Join(got, "\n"), "master-pw")
			require.NotContains(t, strings.Join(got, "\n"), "upgrade --install nullify /chart --values /tmp/values.yaml --timeout")
		})
	}
}

// TestInstallStopsWhenNoRoleCanAskTheDatabases stops the install, and says
// how to give the master user again, when the master Secret is gone and the
// roles of the release cannot sign in yet.
func TestInstallStopsWhenNoRoleCanAskTheDatabases(t *testing.T) {
	withBootstrap := strings.Replace(plannedRestore, `"postgresql":{"mode":"external"}`, `"postgresql":{"mode":"external","external":{"bootstrap":{"masterSecret":"pg-master"}}}`, 1)
	tokenAuth := strings.Replace(withBootstrap, `\"postgresHost\":\"db.test\"`, `\"postgresHost\":\"db.test\",\"readonlyPostgres\":{\"tokenAuth\":true}`, 1)
	tests := []struct {
		name       string
		planned    string
		secret     string
		psql       string
		wantSecret string
	}{
		{name: "token sign-in, Secret gone", planned: tokenAuth, psql: "kubectl*exec */schema-runner --psql *--dbname=postgres",
			wantSecret: "Secret pg-master, which postgresql.external.bootstrap.masterSecret names, does not exist"},
		{name: "password sign-in, Secret without a password", planned: withBootstrap, secret: `{"data":{"username":"YWRtaW4="}}`, psql: "kubectl*exec * psql *--dbname=postgres",
			wantSecret: "Secret pg-master, which postgresql.external.bootstrap.masterSecret names, has no key password"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "helm*--dry-run=client*", out: tt.planned},
				{match: "kubectl*get secret pg-master *", out: tt.secret},
				{match: tt.psql, exit: 1},
			})

			_, _, err := runSelfhosted(t, Options{}, "--kube-context", "prod", "install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight")

			require.ErrorIs(t, err, ErrCommand)
			require.ErrorContains(t, err, tt.wantSecret)
			require.ErrorContains(t, err, "--postgres-master-password")
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "upgrade --install nullify /chart --values /tmp/values.yaml --timeout")
		})
	}
}
