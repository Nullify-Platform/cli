package operator

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/stretchr/testify/require"
)

func TestBackupRefusesBadRecipientBeforeWriting(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm * get values *", out: "{}"},
		{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
	})
	output := filepath.Join(t.TempDir(), "backup")
	recipient := filepath.Join(t.TempDir(), "missing.pem")
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	err := backup(t.Context(), k, backupOptions{output: output, recipient: recipient})

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--recipient")
	require.NoDirExists(t, output)
}

func TestBackupNamesTheRuntimeServerThatItLeavesOut(t *testing.T) {
	tests := []struct {
		name    string
		values  string
		options backupOptions
		want    bool
	}{
		{name: "a separate runtime server", values: `{"postgresql":{"mode":"external","external":{"host":"app.test","hosts":{"runtime":"runtime.test"}}}}`, want: true},
		{name: "the runtime tables on the app server", values: `{"postgresql":{"mode":"external","external":{"host":"app.test","hosts":{"runtime":"app.test"}}}}`},
		{name: "no runtime server", values: `{"postgresql":{"mode":"external","external":{"host":"app.test"}}}`},
		{name: "a backup without databases", values: `{"postgresql":{"mode":"external","external":{"host":"app.test","hosts":{"runtime":"runtime.test"}}}}`,
			options: backupOptions{skipDatabases: true}},
		{name: "a backup without databases of a release that signs in with cloud tokens", values: `{"postgresql":{"mode":"external","external":{"host":"app.test","auth":"rdsIam","hosts":{"runtime":"runtime.test"}}}}`,
			options: backupOptions{skipDatabases: true}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm * get values *", out: tt.values},
				{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
			})
			options := tt.options
			options.output = filepath.Join(t.TempDir(), "backup")
			options.recipient = filepath.Join(t.TempDir(), "missing.pem")
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: &stderr}

			err := backup(t.Context(), k, options)

			require.ErrorIs(t, err, ErrInvalidOption)
			if tt.want {
				require.Contains(t, stderr.String(), "the backup does not hold the runtime database on runtime.test (postgresql.external.hosts.runtime)")
				require.Contains(t, stderr.String(), "key rings of a key rotation")
				return
			}
			require.NotContains(t, stderr.String(), "runtime database")
		})
	}
}

func TestRuntimeCopyAdviceGivesTheWholeCommand(t *testing.T) {
	tests := []struct {
		name   string
		values string
		dir    string
		want   string
	}{
		{name: "the defaults of the chart", values: `{"postgresql":{"external":{"hosts":{"runtime":"runtime.test"}}}}`, dir: "/b/one/",
			want: "(server-ca.pem is the CA certificate of the server). It asks for the password: pg_dump --format=custom --file=/b/one-runtime.dump --dbname='host=runtime.test port=5432 user=postgres dbname=nullify sslmode=verify-full sslrootcert=server-ca.pem'"},
		{name: "another port, role and database", values: `{"postgresql":{"external":{"port":6432,"ownerUser":"the owner","hosts":{"runtime":"runtime.test"}}},"advanced":{"postgresql":{"databases":{"app":"appdb"}}}}`, dir: "/b/my backup",
			want: `--file='/b/my backup-runtime.dump' --dbname='host=runtime.test port=6432 user='\''the owner'\'' dbname=appdb sslmode=verify-full sslrootcert=server-ca.pem'`},
		{name: "a client certificate", values: `{"postgresql":{"external":{"sslMode":"require","clientCertSecret":"pg-client","hosts":{"runtime":"runtime.test"}}}}`, dir: "/b/one",
			want: "(client.crt and client.key are tls.crt and tls.key of Secret pg-client). It asks for the password: pg_dump --format=custom --file=/b/one-runtime.dump --dbname='host=runtime.test port=5432 user=postgres dbname=nullify sslmode=require sslcert=client.crt sslkey=client.key'"},
		{name: "a cluster backup without a directory", values: `{"postgresql":{"external":{"sslMode":"require","hosts":{"runtime":"runtime.test"}}}}`,
			want: "server. It asks for the password: pg_dump --format=custom --file=nullify-runtime.dump --dbname='host=runtime.test port=5432 user=postgres dbname=nullify sslmode=require'"},
		{name: "sign-in with cloud tokens", values: `{"postgresql":{"mode":"external","external":{"auth":"rdsIam","hosts":{"runtime":"runtime.test"}}}}`, dir: "/b/one",
			want: "Take a provider snapshot of that server directly after each backup"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			require.NoError(t, json.Unmarshal([]byte(tt.values), values))

			require.Contains(t, runtimeCopyAdvice(values, tt.dir), tt.want)
		})
	}
}

func TestBackupVerifyNamesTheRuntimeServerThatTheBackupLeavesOut(t *testing.T) {
	const left = "WARN  runtime database: the backup does not hold the runtime database on runtime.test (postgresql.external.hosts.runtime)"
	tests := []struct {
		name    string
		values  string
		wantErr error
		want    []string
		notWant string
	}{
		{name: "a separate runtime server", values: "postgresql: {mode: external, external: {host: app.test, hosts: {runtime: runtime.test}}}\n",
			want: []string{left, "key rings of a key rotation", "only when that server is lost, never in a normal rollback"}, notWant: "FAIL"},
		{name: "the runtime tables on the app server", values: "postgresql: {mode: external, external: {host: app.test, hosts: {runtime: app.test}}}\n", notWant: "runtime database"},
		{name: "a PostgreSQL in the cluster", values: "{}\n", notWant: "runtime database"},
		{name: "values that are not YAML", values: "postgresql: {\n", wantErr: ErrChecksFailed, want: []string{"FAIL  runtime database: decode the values of the backup"}, notWant: "WARN  runtime database"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := rollbackBackup(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "values.yaml"), []byte(tt.values), 0o600))
			require.NoError(t, writeChecksums(dir))
			fakeTools(t, nil)

			out, _, err := runSelfhosted(t, Options{}, "backup", "verify", dir, "--offline")

			require.ErrorIs(t, err, tt.wantErr)
			for _, text := range tt.want {
				require.Contains(t, out, text)
			}
			require.NotContains(t, out, tt.notWant)
		})
	}
}

func TestBackupRefusesTokenDatabaseDumpsBeforeWriting(t *testing.T) {
	tests := []struct {
		name    string
		values  string
		options backupOptions
		want    string
	}{
		{name: "local database dumps", want: "use a local backup with --skip-databases"},
		{name: "in-cluster backups that the release does not have", options: backupOptions{inCluster: true}, want: "--in-cluster needs advanced.backup.enabled"},
		{name: "cronjob database dumps", values: `{"advanced":{"backup":{"enabled":true}}}`, options: backupOptions{inCluster: true}, want: "use a local backup with --skip-databases"},
		{name: "local values and Secrets proceed to validate the recipient", options: backupOptions{skipDatabases: true}, want: "--recipient too when setup kept no backup certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm * get values *", out: cmp.Or(tt.values, "{}")},
				{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{\"readonlyPostgres\":{\"tokenAuth\":true}}"}}`},
			})
			options := tt.options
			options.output = filepath.Join(t.TempDir(), "backup")
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

			err := backup(t.Context(), k, options)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, tt.want)
			require.NoDirExists(t, options.output)
		})
	}
}

// TestBackupInClusterPreviewRefusesAsTheBackup runs the command with and
// without --apply on a release that has no scheduled backup.
func TestBackupInClusterPreviewRefusesAsTheBackup(t *testing.T) {
	for _, args := range [][]string{{"--in-cluster"}, {"--in-cluster", "--apply", "--yes"}} {
		testHome(t)
		fakeTools(t, []response{
			{match: "helm * get values *", out: "{}"},
			{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
		})

		out, _, err := runSelfhosted(t, Options{}, append([]string{"backup", "--kube-context", "c"}, args...)...)

		require.ErrorIs(t, err, ErrInvalidOption, args)
		require.ErrorContains(t, err, "--in-cluster needs advanced.backup.enabled", args)
		require.NotContains(t, out, "would back up", args)
	}
}

func TestBackupStagingExcludesConcurrentWriter(t *testing.T) {
	output := filepath.Join(t.TempDir(), "backup")
	staging, _, err := stageBackup(output)
	require.NoError(t, err)

	_, _, err = stageBackup(output)
	require.ErrorIs(t, err, ErrOutputExists)
	require.DirExists(t, staging)
}

func TestBackupFailureCleansOnlyCreatedOutput(t *testing.T) {
	tests := []struct {
		name         string
		existing     bool
		wantDirError error
	}{
		{name: "new output is removed", wantDirError: os.ErrNotExist},
		{name: "existing output is kept", existing: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, []response{
				{match: "helm * get values *", out: "{}"},
				{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
				{match: "helm * get metadata *", exit: 1},
			})
			dir := filepath.Dir(log)
			recipient := filepath.Join(dir, "recipient.pem")
			output := filepath.Join(t.TempDir(), "nested", "backup")
			if tt.existing {
				require.NoError(t, os.MkdirAll(output, 0o700))
			}
			require.NoError(t, os.WriteFile(filepath.Join(dir, "openssl"), []byte("#!/bin/sh\nexit 0\n"), 0o700))
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

			err := backup(t.Context(), k, backupOptions{output: output, recipient: recipient})

			require.ErrorContains(t, err, "read release nullify")
			_, err = os.Stat(output)
			require.ErrorIs(t, err, tt.wantDirError)
			require.NoDirExists(t, filepath.Join(output, ".nullify-backup"))
		})
	}
}

func TestRemoveEmptyBackupOutputPreservesConcurrentContent(t *testing.T) {
	output := filepath.Join(t.TempDir(), "backup")
	require.NoError(t, os.WriteFile(output, []byte("other writer"), 0o600))
	require.Error(t, removeEmptyBackupOutput(output))
	data, err := os.ReadFile(output)
	require.NoError(t, err)
	require.Equal(t, "other writer", string(data))
}

func TestPublishBackupPreservesConcurrentOutput(t *testing.T) {
	output := t.TempDir()
	staging, _, err := stageBackup(output)
	require.NoError(t, err)
	concurrent := filepath.Join(output, "values.yaml")
	require.NoError(t, os.WriteFile(concurrent, []byte("other writer"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(staging, "values.yaml"), []byte("this backup"), 0o600))

	require.ErrorIs(t, publishBackup(output, staging), ErrOutputExists)
	require.ErrorIs(t, publishBackupFile(staging, output, "values.yaml"), ErrOutputExists)
	require.NoError(t, os.RemoveAll(staging))
	require.NoError(t, removeEmptyBackupOutput(output))
	data, err := os.ReadFile(concurrent)
	require.NoError(t, err)
	require.Equal(t, "other writer", string(data))
}

func TestPublishBackupMovesManifestLast(t *testing.T) {
	output := t.TempDir()
	staging, _, err := stageBackup(output)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(staging, "databases"), 0o700))
	for _, name := range []string{"values.yaml", secretsFile, checksumsFile, "release.json"} {
		require.NoError(t, os.WriteFile(filepath.Join(staging, name), []byte(name), 0o600))
	}

	require.ErrorContains(t, publishBackup(output, staging), "publish backup buckets.json")
	require.NoFileExists(t, filepath.Join(output, "release.json"))
	require.NoFileExists(t, filepath.Join(output, checksumsFile))
	require.NoFileExists(t, filepath.Join(output, "values.yaml"))
	require.FileExists(t, filepath.Join(staging, "values.yaml"))

	require.NoError(t, os.WriteFile(filepath.Join(staging, "buckets.json"), []byte("{}"), 0o600))
	require.NoError(t, publishBackup(output, staging))
	require.FileExists(t, filepath.Join(output, "release.json"))
	require.DirExists(t, filepath.Join(output, "databases"))
}

func TestWarnMissingLicense(t *testing.T) {
	tests := []struct {
		name     string
		secret   string
		existing string
		want     string
	}{
		{name: "an absent default Secret", secret: "", want: "Secret nullify-license"},
		{name: "an absent named Secret", secret: "", existing: "my-license", want: "Secret my-license"},
		{name: "a present Secret", secret: "secret/nullify-license\n", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl * get secret *", out: tt.secret}})
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &stderr}
			values := &chartValues{}
			values.License.ExistingSecret = tt.existing

			warnMissingLicense(t.Context(), k, values)

			if tt.want == "" {
				require.Empty(t, stderr.String())
				return
			}
			require.Contains(t, stderr.String(), tt.want)
			require.Contains(t, stderr.String(), "nullify selfhosted license install")
		})
	}
}

func TestUpgradeRejectsTokenDatabaseBackupBeforePlanning(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm * list *", out: `[{"name":"nullify"}]`},
		{match: "helm * get values *", out: "{}"},
		{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{\"readonlyPostgres\":{\"tokenAuth\":true}}"}}`},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

	o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: "/chart"}, backupDir: "backup"}}
	err := runUpgrade(t.Context(), k, strings.NewReader(""), o, nil)

	require.ErrorIs(t, err, ErrInvalidOption)
	require.ErrorContains(t, err, "--backup-skip-databases")
	require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "--dry-run")
}

func TestLocalBackupAndRestoreUseTargetServers(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const postgres = `{"postgresql":{"mode":"external","external":{"hosts":{"vulnDatabase":"vuln.test","temporal":"workflow.test"}}},
		"advanced":{"postgresql":{"databases":{"app":"appdb","vulnDatabase":"findings","temporal":"work","temporalVisibility":"visibility"}}}}`
	const facts = `{"data":{"facts.json":"{\"databases\":[\"appdb\",\"findings\",\"work\",\"visibility\"]}"}}`
	log := fakeTools(t, []response{
		{match: "helm * get values *", out: postgres},
		{match: kctl + "get configmap *", out: facts},
		{match: kctl + "get deployment *", out: apiTemplate},
		{match: kctl + "exec * pg-tool dump *", out: "dump"},
		{match: kctl + "exec * pg_restore --list *", out: tocAnswer("", 0)},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	values, err := installedRelease(t.Context(), k)
	require.NoError(t, err)
	require.NoError(t, checkBackupMode(values, backupOptions{}, "--skip-databases"))

	dir := t.TempDir()
	dumps := filepath.Join(dir, "databases")
	require.NoError(t, os.Mkdir(dumps, 0o700))
	databases, err := dumpDatabases(t.Context(), k, values, values.facts.Databases, dumps, "--skip-databases")
	require.NoError(t, err)
	require.Equal(t, []string{"appdb", "findings", "work", "visibility"}, databases)

	values.PostgreSQL.External.Hosts.VulnDatabase = "recovery.test"
	_, load, err := planRestore(t.Context(), k, values, restoreOptions{from: dir}, databases, nil)
	require.NoError(t, err)
	require.NoError(t, checkTemporalStopped(t.Context(), k, values))
	require.NoError(t, load(t.Context()))

	var commands []string
	for _, call := range loggedCalls(t, log) {
		if _, command, ok := strings.Cut(call, " -c toolbox -- "); ok {
			commands = append(commands, command)
		}
	}
	require.Equal(t, []string{
		"sh -c " + firstQueryScript + " sh appdb",
		"sh -c " + dumpScript + " sh appdb",
		"env PGHOST=vuln.test sh -c " + firstQueryScript + " sh findings",
		"env PGHOST=vuln.test sh -c " + dumpScript + " sh findings",
		"env PGHOST=workflow.test sh -c " + firstQueryScript + " sh work",
		"env PGHOST=workflow.test sh -c " + dumpScript + " sh work",
		"env PGHOST=workflow.test sh -c " + dumpScript + " sh visibility",
		"psql -XAtq -v ON_ERROR_STOP=1 -v database=work --dbname=work --host=workflow.test",
		"psql -XAtq -v ON_ERROR_STOP=1 -v database=visibility --dbname=visibility --host=workflow.test",
		strings.Join(tocScriptCommand(), " "),
		"sh -c " + restoreScript + " sh appdb " + keepLicenseStateSQL + " " + mergeLicenseStateSQL,
		strings.Join(tocScriptCommand(), " "),
		"env PGHOST=recovery.test sh -c " + restoreScript + " sh findings  ",
		strings.Join(tocScriptCommand(), " "),
		"env PGHOST=workflow.test sh -c " + restoreScript + " sh work  ",
		strings.Join(tocScriptCommand(), " "),
		"env PGHOST=workflow.test sh -c " + restoreScript + " sh visibility  ",
	}, commands)
}

// externalTemporal is a release with the Temporal databases on an external
// server.
func externalTemporal() *chartValues {
	values := splitDatabases()
	values.facts.Databases = []string{"nullify", "temporal"}
	values.PostgreSQL.External.ExistingSecret = "postgres"
	values.Advanced.PostgreSQL.Roles.Temporal = "nullify_temporal"
	return values
}

func TestTemporalDatabasesUseTheLoginOfTheirOwner(t *testing.T) {
	values := externalTemporal()
	wrapped := []string{"sh", "-c", temporalLoginScript, "sh", "env", "PGHOST=APP.test.", "sh", "-c", "script", "sh", "temporal", "arg"}
	require.Equal(t, wrapped, databaseScript("script", values, "temporal", "arg"))
	require.Equal(t, []string{"sh", "-c", "script", "sh", "nullify"}, databaseScript("script", values, "nullify"))

	user, secret := values.temporalLogin()
	require.Equal(t, []string{"nullify_temporal", "postgres"}, []string{user, secret})
	values.Advanced.Temporal.PostgreSQL.User, values.Advanced.Temporal.PostgreSQL.ExistingSecret = "workflow", "temporal-login"
	user, secret = values.temporalLogin()
	require.Equal(t, []string{"workflow", "temporal-login"}, []string{user, secret})

	values.PostgreSQL.Mode = "internal"
	require.Equal(t, []string{"psql"}, asDatabaseOwner(values, "temporal", []string{"psql"}))
}

func TestTemporalLoginScript(t *testing.T) {
	run := func(password string) string {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", temporalLoginScript, "sh", "sh", "-c", `echo "$PGUSER $PGPASSWORD $1"`, "sh", "two words")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PGUSER=owner", "PGPASSWORD=owner-password", temporalUserEnv + "=nullify_temporal", temporalPasswordEnv + "=" + password}
		out, err := cmd.Output()
		require.NoError(t, err)
		return strings.TrimSpace(string(out))
	}
	require.Equal(t, "nullify_temporal temporal-password two words", run("temporal-password"))
	require.Equal(t, "owner owner-password two words", run(""))
}

func TestToolboxHoldsTheTemporalLogin(t *testing.T) {
	template := podTemplate{Spec: map[string]any{"initContainers": []any{map[string]any{"name": "wait-for-schema", "image": "schema-runner"}}}}
	environment := func(values *chartValues) string {
		manifest, err := toolboxManifest("nullify", template, values, toolboxDatabase)
		require.NoError(t, err)
		data, err := json.Marshal(manifest)
		require.NoError(t, err)
		return string(data)
	}

	values := externalTemporal()
	require.Contains(t, environment(values), `"secretKeyRef":{"key":"temporal-password","name":"postgres","optional":true}`)
	values.PostgreSQL.Mode = "internal"
	require.NotContains(t, environment(values), temporalPasswordEnv)
}

func TestTocSchemasNamesTheSchemasOfTheDump(t *testing.T) {
	const toc = `;
; Archive created at 2026-12-16 00:00:00 UTC
;
5; 2615 2200 SCHEMA - public pg_database_owner
6; 2615 16384 SCHEMA - nullify_release owner
2; 3079 16390 EXTENSION - pgcrypto
215; 1259 16385 TABLE public findings owner
216; 1259 16386 SEQUENCE public jobs_id_seq owner
217; 1259 16387 MATERIALIZED VIEW reporting daily owner
218; 1247 16388 TYPE nullify_release state owner
3412; 0 16385 TABLE DATA audit findings owner
3260; 1259 16400 INDEX public idx_jobs owner
3300; 2606 16401 CONSTRAINT archive findings findings_pkey owner
256; 1255 16422 FUNCTION app f(integer, text) owner
257; 1255 16423 PROCEDURE jobs p() owner
`
	require.Equal(t, []string{"app", "jobs", "nullify_release", "public", "reporting"}, tocSchemas(toc))
}

func TestRestoreClearsTheSchemasOfTheDumpInTheRestoreTransaction(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const facts = `{"data":{"facts.json":"{\"databases\":[\"appdb\"]}"}}`
	log := fakeTools(t, []response{
		{match: "helm * get values *", out: `{"advanced":{"postgresql":{"databases":{"app":"appdb"}}}}`},
		{match: kctl + "get configmap *", out: facts},
		{match: kctl + "get deployment *", out: apiTemplate},
		{match: kctl + "exec * pg_restore --list *", out: tocAnswer(";\n215; 1259 16385 TABLE public findings owner\n", 0)},
	})
	k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}
	values, err := installedRelease(t.Context(), k)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "databases", "appdb.dump"), []byte("dump"), 0o600))

	require.NoError(t, restoreDatabases(t.Context(), k, values, dir, []string{"appdb"}))

	var commands []string
	for _, call := range loggedCalls(t, log) {
		if _, command, ok := strings.Cut(call, " -c toolbox -- "); ok {
			commands = append(commands, command)
		}
	}
	require.Len(t, commands, 2)
	require.Equal(t, strings.Join(tocScriptCommand(), " "), commands[0])
	restore := commands[1]
	require.True(t, strings.HasPrefix(restore, "sh -c "), restore)
	require.Contains(t, restore, "pg_restore --clean --if-exists --file=-")
	require.Contains(t, restore, "psql -X -q -v ON_ERROR_STOP=1 --single-transaction --output=/dev/null --file=-")
	require.Contains(t, restore, "set_config('nullify.restore_schemas', 'public', true)")
	require.Contains(t, restore, "DROP %s IF EXISTS %I.%I CASCADE")
	require.Contains(t, restore, "DROP ROUTINE IF EXISTS %I.%I(%s) CASCADE")
	require.Contains(t, restore, "DROP SCHEMA IF EXISTS %I CASCADE")
	require.Contains(t, restore, " sh appdb "+keepLicenseStateSQL+"SELECT set_config(")
}

func TestClearSchemasSQLQuotesSchemaNames(t *testing.T) {
	require.Empty(t, clearSchemasSQL(nil))
	require.True(t, strings.HasPrefix(clearSchemasSQL([]string{"o'brien", "public"}), "SELECT set_config('nullify.restore_schemas', 'o''brien,public', true); DO $restore$"))
}

func TestUnsafeDatabaseLayoutRefusedBeforeChanges(t *testing.T) {
	for _, tt := range []struct {
		name      string
		databases []string
	}{
		{"missing server role", []string{"app"}},
		{"unknown server role", []string{"app", "vuln", "extra"}},
		{"duplicate dump name", []string{"app", "vuln", "vuln"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, nil)
			values := &chartValues{facts: chartFacts{Databases: tt.databases}}
			values.PostgreSQL.Mode = "external"
			values.PostgreSQL.External.Hosts.VulnDatabase = "other.test"
			values.Advanced.PostgreSQL.Databases.App = "app"
			values.Advanced.PostgreSQL.Databases.VulnDatabase = "vuln"

			err := checkBackupMode(values, backupOptions{}, "--backup-skip-databases")
			require.ErrorIs(t, err, ErrInvalidOption)
			require.ErrorContains(t, err, "provider snapshots")
			require.NoError(t, checkBackupMode(values, backupOptions{skipDatabases: true}, "--skip-databases"))
			_, load, err := planRestore(t.Context(), &kube{}, values, restoreOptions{}, tt.databases, nil)
			require.ErrorIs(t, err, ErrInvalidOption)
			require.Nil(t, load)
			require.Empty(t, loggedCalls(t, log))
		})
	}
}

func TestDumpedDatabasesLeaveOutTheVulnDatabaseOnlyWhenAsked(t *testing.T) {
	values := &chartValues{}
	values.facts.Databases = []string{"appdb", "findings", "work"}
	values.Advanced.PostgreSQL.Databases.VulnDatabase = "findings"

	names, left := dumpedDatabases(values, backupOptions{skipVulnDatabase: true})
	require.Equal(t, []string{"appdb", "work"}, names)
	require.Equal(t, "findings", left)
	require.Equal(t, []string{"appdb", "findings", "work"}, values.facts.Databases)
	require.Contains(t, vulnDatabaseNote(left), "--backup-include-vuln-database")

	names, left = dumpedDatabases(values, backupOptions{})
	require.Equal(t, []string{"appdb", "findings", "work"}, names)
	require.Empty(t, left)

	values.Advanced.PostgreSQL.Databases.VulnDatabase = "other"
	names, left = dumpedDatabases(values, backupOptions{skipVulnDatabase: true})
	require.Equal(t, []string{"appdb", "findings", "work"}, names)
	require.Empty(t, left)
}

func TestUpgradeBackupIncludesTheVulnDatabaseWhenAReleaseMigratesIt(t *testing.T) {
	const note = "includes the vulnerability database, because release"
	unsigned := chartArchive(t, nil)
	tests := []struct {
		name      string
		to        string
		chart     string
		skipVulns bool
		added     map[string][]string
		missing   string
		skipDumps bool
		wantNote  string
	}{
		{name: "a target without vulnerability database migrations", to: "1.3.0"},
		{name: "a target with vulnerability database migrations", to: "1.3.0", added: map[string][]string{"1.3.0": {"20261201000000_findings.sql"}},
			wantNote: note + " 1.3.0 adds migrations to it. A rollback to the backup returns it to the schema of release 1.2.0"},
		{name: "a release before the target with vulnerability database migrations", to: "1.4.0", added: map[string][]string{"1.3.0": {"20261201000000_findings.sql"}},
			wantNote: note + " 1.3.0 adds migrations to it"},
		{name: "a backup without database dumps", to: "1.3.0", added: map[string][]string{"1.3.0": {"20261201000000_findings.sql"}}, skipDumps: true},
		{name: "a release before the target whose manifest cannot be read", to: "1.4.0", missing: "1.3.0",
			wantNote: note + " 1.3.0 adds migrations to it"},
		{name: "a chart of --chart", chart: unsigned, wantNote: note + " " + unsigned + " of --chart has no signed release.json"},
		{name: "a chart of --chart without the vulnerability database", chart: unsigned, skipVulns: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, upgradeResponses(t, runHolder(t, "me@host/run-1")))
			fixture, _ := backupFixture(t)
			src := testSource(chartArchive(t, nil), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"}, release.IndexEntry{Version: "1.4.0"})
			for version, added := range tt.added {
				src.manifests[version].Upgrade.Migrations.VulnDatabase.Added = added
			}
			delete(src.manifests, tt.missing)
			o := upgradeOptions{
				release: releaseOptions{backupDir: filepath.Join(t.TempDir(), "backup"), timeout: "45m", skipPreflight: true},
				backup:  backupOptions{recipient: filepath.Join(fixture, "cert.pem"), skipDatabases: tt.skipDumps, timeout: "45m"},
				to:      tt.to, cliVersion: "0.44.0", backupSkipVulnDatabase: tt.skipVulns,
			}
			o.release.chart.ref = tt.chart
			k := testKube()

			err := runUpgrade(t.Context(), k, strings.NewReader(""), o, src)

			require.ErrorIs(t, err, nil, "%s", k.stderr.(*bytes.Buffer).String())
			require.Equal(t, tt.wantNote != "", strings.Contains(k.stdout.(*bytes.Buffer).String(), note))
			require.Contains(t, k.stdout.(*bytes.Buffer).String(), tt.wantNote)
		})
	}
}

func TestUpgradeBackupDumpsTheVulnDatabaseWhenAReleaseMigratesIt(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const facts = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":1,\"migrationKey\":\"0123456789abcdef\",\"databases\":[\"nullify\",\"vuln_database\"]}"}}`
	tests := []struct {
		name          string
		added         []string
		wantVulnDump  bool
		wantInJournal bool
	}{
		{name: "the target adds vulnerability database migrations", added: []string{"20261201000000_findings.sql"}, wantVulnDump: true, wantInJournal: true},
		{name: "the target adds none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			holder := runHolder(t, "me@host/run-1")
			calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
				response{match: "kubectl*get configmap nullify-operator*", out: facts},
				response{match: "helm*get values*", out: `{"advanced":{"postgresql":{"databases":{"app":"nullify","vulnDatabase":"vuln_database"}}}}`},
				response{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				response{match: "kubectl*exec * pg-tool dump *", out: "dump"},
				response{match: "kubectl*exec * pg_restore --list *", out: tocAnswer(";\n215; 1259 16390 TABLE public findings owner\n", 0)},
				response{match: "kubectl*exec * psql -XAtq -v ON_ERROR_STOP=1 -v creators=*", out: "16\n"},
			))
			fixture, _ := backupFixture(t)
			src := testSource(chartArchive(t, map[string]string{"export-secrets.sh": exportScript}), release.IndexEntry{Version: "1.2.0"}, release.IndexEntry{Version: "1.3.0"})
			src.manifests["1.3.0"].Upgrade.Migrations.VulnDatabase.Added = tt.added
			o := upgradeOptions{
				release: releaseOptions{backupDir: filepath.Join(t.TempDir(), "backup"), timeout: "45m", skipPreflight: true},
				backup:  backupOptions{recipient: filepath.Join(fixture, "cert.pem"), timeout: "45m"},
				to:      "1.3.0", apply: true, yes: true, skipVerify: true, cliVersion: "0.44.0",
			}
			k := testKube()

			err := runUpgrade(t.Context(), k, strings.NewReader(""), o, src)

			require.ErrorIs(t, err, nil, "%s", k.stderr.(*bytes.Buffer).String())
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.Contains(t, got, " sh nullify", "the app database is dumped")
			require.Equal(t, tt.wantVulnDump, strings.Contains(got, " sh vuln_database"), "the vulnerability database is dumped")
			j, _ := lastJournal(t, calls)
			require.Equal(t, tt.wantInJournal, j.IncludeVulnDatabase, "a resume keeps the choice")
		})
	}
}

func TestUpgradeResumeKeepsTheVulnDatabaseChoiceOfTheJournal(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const facts = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":1,\"migrationKey\":\"0123456789abcdef\",\"databases\":[\"nullify\",\"vuln_database\"]}"}}`
	tests := []struct {
		name         string
		include      bool
		wantVulnDump bool
	}{
		{name: "the journal includes the vulnerability database", include: true, wantVulnDump: true},
		{name: "the journal leaves it out"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			holder := runHolder(t, "me@host/run-2")
			chart := chartArchive(t, map[string]string{"export-secrets.sh": exportScript})
			fixture, _ := backupFixture(t)
			output := filepath.Join(t.TempDir(), "backup")
			require.NoError(t, os.MkdirAll(filepath.Join(output, ".nullify-backup", "databases"), 0o700))
			stopped := journal{Operation: operationUpgrade, Holder: "me@host/run-1", State: journalInterrupted, Chart: chart, ChartSHA256: sha256Hex(mustRead(t, chart)),
				BackupDir: output, Recipient: filepath.Join(fixture, "cert.pem"), IncludeVulnDatabase: tt.include, SkipVerify: true,
				Steps: []journalStep{{Name: stepPreflight, State: stepSkipped}, {Name: stepQuiesce, State: stepDone}, {Name: stepBackup, State: stepFailed}}}
			calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
				response{match: "kubectl*get configmap nullify-maintenance*", out: journalConfigMap(t, stopped)},
				response{match: "kubectl*get lease*", out: leaseJSON(t, "me@host/run-1", time.Now()), next: leaseJSON(t, holder, time.Now())},
				response{match: "kubectl*get configmap nullify-operator*", out: facts},
				response{match: "helm*get values*", out: `{"advanced":{"postgresql":{"databases":{"app":"nullify","vulnDatabase":"vuln_database"}}}}`},
				response{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
				response{match: "kubectl*exec * pg-tool dump *", out: "dump"},
				response{match: "kubectl*exec * pg_restore --list *", out: tocAnswer(";\n215; 1259 16390 TABLE public findings owner\n", 0)},
				response{match: "kubectl*exec * psql -XAtq -v ON_ERROR_STOP=1 -v creators=*", out: "16\n"},
			))
			o := upgradeOptions{release: releaseOptions{chart: chartSource{ref: chart}, timeout: "45m"}, backup: backupOptions{timeout: "45m"}, apply: true, resume: true, yes: true, cliVersion: "0.44.0"}
			k := testKube()

			err := runUpgrade(t.Context(), k, strings.NewReader(""), o, nil)

			require.ErrorIs(t, err, nil, "%s", k.stderr.(*bytes.Buffer).String())
			got := strings.Join(loggedCalls(t, calls), "\n")
			require.Contains(t, got, " sh nullify", "the app database is dumped")
			require.Equal(t, tt.wantVulnDump, strings.Contains(got, " sh vuln_database"), "the vulnerability database is dumped")
		})
	}
}

func TestUpgradeBackupLeavesOutTheVulnDatabaseByDefault(t *testing.T) {
	cmd := upgradeCommand(&settings{})
	flag := cmd.Flags().Lookup("backup-include-vuln-database")
	require.NotNil(t, flag)
	require.Equal(t, "false", flag.DefValue)

	o := upgradeOptions{}.fromJournal(&journal{BackupDir: "b", IncludeVulnDatabase: true})
	require.True(t, o.backupVulnDatabase)
	o = upgradeOptions{backupVulnDatabase: true}.fromJournal(&journal{BackupDir: "b"})
	require.False(t, o.backupVulnDatabase)
}

// dumpResetKubectl answers pg_dump with a partial dump and a reset
// connection for the first $FAIL_DUMPS calls, and passes other calls to the
// fake kubectl.
const dumpResetKubectl = `#!/usr/bin/env bash
if [[ "$*" == *"pg-tool dump"* ]]; then
  printf 'kubectl %s\n' "$*" >>"$FAKE_DIR/calls.log"
  n=$(( $(cat "$FAKE_DIR/dumps" 2>/dev/null || echo 0) + 1 ))
  echo "$n" >"$FAKE_DIR/dumps"
  if (( n <= FAIL_DUMPS )); then
    printf 'part'
    echo 'error: read tcp: connection reset by peer' >&2
    exit 1
  fi
  printf 'dump'
  exit 0
fi
exec "$FAKE_DIR/base/kubectl" "$@"
`

func TestDumpDatabasesTriesAnInterruptedDumpAgain(t *testing.T) {
	const facts = `{"data":{"facts.json":"{\"databases\":[\"appdb\",\"work\"]}"}}`
	tests := []struct {
		name      string
		failures  int
		wantDumps int
		wantErr   bool
	}{
		{name: "two resets then a dump", failures: 2, wantDumps: 4},
		{name: "three resets", failures: 3, wantDumps: 3, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, []response{
				{match: "helm * get values *", out: "{}"},
				{match: kctl + "get configmap *", out: facts},
				{match: kctl + "get deployment *", out: `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`},
			})
			dir := filepath.Dir(log)
			require.NoError(t, os.Mkdir(filepath.Join(dir, "base"), 0o700))
			require.NoError(t, os.Rename(filepath.Join(dir, "kubectl"), filepath.Join(dir, "base", "kubectl")))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "kubectl"), []byte(dumpResetKubectl), 0o700))
			t.Setenv("FAIL_DUMPS", strconv.Itoa(tt.failures))
			delay := dumpRetryDelay
			dumpRetryDelay = 0
			t.Cleanup(func() { dumpRetryDelay = delay })
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: &stderr}
			values, err := installedRelease(t.Context(), k)
			require.NoError(t, err)
			dumps := t.TempDir()

			databases, err := dumpDatabases(t.Context(), k, values, values.facts.Databases, dumps, "--backup-skip-databases")

			var calls int
			for _, call := range loggedCalls(t, log) {
				if strings.Contains(call, "pg-tool dump") {
					calls++
				}
			}
			require.Equal(t, tt.wantDumps, calls)
			if tt.wantErr {
				require.Error(t, err)
				require.ErrorContains(t, err, "dump database appdb")
				require.ErrorContains(t, err, "3 attempts failed")
				require.ErrorContains(t, err, "--backup-skip-databases")
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"appdb", "work"}, databases)
			require.Contains(t, stderr.String(), "the dump of database appdb stopped")
			require.Contains(t, stderr.String(), "attempt 3 of 3")
			for _, database := range databases {
				data, err := os.ReadFile(filepath.Join(dumps, database+".dump"))
				require.NoError(t, err)
				require.Equal(t, "dump", string(data))
			}
		})
	}
}

// TestDatabaseScriptsTakeTheClientOfTheServer runs the toolbox scripts with
// fake PostgreSQL clients, with and without pg-tool in the image.
func TestDatabaseScriptsTakeTheClientOfTheServer(t *testing.T) {
	const (
		pgTool    = "#!/bin/sh\n[ \"$1\" = sql ] && echo 'CREATE TABLE from_pg_tool ();' || echo \"pg-tool $*\"\n"
		pgDump    = "#!/bin/sh\necho \"pg_dump $*\"\n"
		pgRestore = "#!/bin/sh\nprintf 'SET lock_timeout = 0;\\nSET transaction_timeout = 0;\\nDROP EXTENSION IF EXISTS vector;\\nCREATE EXTENSION IF NOT EXISTS vector;\\nCOMMENT ON EXTENSION vector IS 1;\\nCREATE TABLE t ();\\nCOPY t FROM stdin;\\nDROP EXTENSION row;\\n'\nexit ${RESTORE_EXIT:-0}\n"
		psql      = "#!/bin/sh\ncat\n"
	)
	for _, tt := range []struct {
		name        string
		tools       map[string]string
		restoreExit string
		after       string
		wantDump    string
		wantRestore string
	}{
		{name: "pg-tool", tools: map[string]string{"pg-tool": pgTool},
			wantDump: "pg-tool dump app --format=custom\n", wantRestore: "CLEAR\nCREATE TABLE from_pg_tool ();\n"},
		{name: "image of an earlier release",
			wantDump: "pg_dump --format=custom --dbname=app\n", wantRestore: "CLEAR\nSET lock_timeout = 0;\nCREATE EXTENSION IF NOT EXISTS vector;\nCREATE TABLE t ();\nCOPY t FROM stdin;\nDROP EXTENSION row;\n"},
		{name: "unreadable dump", restoreExit: "1",
			wantDump: "pg_dump --format=custom --dbname=app\n", wantRestore: "CLEAR\nSET lock_timeout = 0;\nCREATE EXTENSION IF NOT EXISTS vector;\nCREATE TABLE t ();\nCOPY t FROM stdin;\nDROP EXTENSION row;\n\n\\.\n\\restore_failed\n"},
		{name: "SQL after the dump", tools: map[string]string{"pg-tool": pgTool}, after: "AFTER",
			wantDump: "pg-tool dump app --format=custom\n", wantRestore: "CLEAR\nCREATE TABLE from_pg_tool ();\nAFTER\n"},
		{name: "SQL after an unreadable dump comes after the command that stops psql", restoreExit: "1", after: "AFTER",
			wantDump: "pg_dump --format=custom --dbname=app\n", wantRestore: "CLEAR\nSET lock_timeout = 0;\nCREATE EXTENSION IF NOT EXISTS vector;\nCREATE TABLE t ();\nCOPY t FROM stdin;\nDROP EXTENSION row;\n\n\\.\n\\restore_failed\nAFTER\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bin := t.TempDir()
			tools := map[string]string{"pg_dump": pgDump, "pg_restore": pgRestore, "psql": psql}
			maps.Copy(tools, tt.tools)
			for name, script := range tools {
				require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700))
			}
			run := func(script string, args ...string) string {
				command := exec.CommandContext(t.Context(), "bash", append([]string{"-c", script, "sh", "app"}, args...)...)
				command.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "RESTORE_EXIT=" + tt.restoreExit}
				out, err := command.Output()
				require.NoError(t, err)
				return string(out)
			}

			require.Equal(t, tt.wantDump, run(dumpScript))
			require.Equal(t, tt.wantRestore, run(restoreScript, "CLEAR", tt.after))
		})
	}
}

func TestBackupRestrictsSecretsCMSPermissions(t *testing.T) {
	fixture, _ := backupFixture(t)
	chart := chartArchive(t, map[string]string{
		"export-secrets.sh": "#!/bin/sh\nprintf secret > \"$4\"\nchmod 644 \"$4\"\n",
	})
	fakeTools(t, []response{
		{match: "helm * get values *", out: "{}"},
		{match: "helm * status *", out: `{"version":1,"info":{"status":"deployed"}}`},
		{match: "helm * get metadata *", out: `{"version":"1.2.0","appVersion":"1.2.0","revision":1}`},
		{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
		{match: "kubectl * get lease *", out: ""},
		{match: "kubectl * config view *", out: "apiVersion: v1\nkind: Config\n"},
	})
	output := filepath.Join(t.TempDir(), "backup")
	k := &kube{context: "test-ctx", namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

	err := backup(t.Context(), k, backupOptions{
		chart:         chartSource{ref: chart},
		recipient:     filepath.Join(fixture, "cert.pem"),
		output:        output,
		skipDatabases: true,
	})
	require.NoError(t, err)
	info, err := os.Stat(filepath.Join(output, secretsFile))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestBackupWarnsThatTheDumpsOfARunningReleaseDisagree(t *testing.T) {
	tests := []struct {
		name    string
		options backupOptions
		want    bool
	}{
		{name: "a backup of a running release", want: true},
		{name: "a backup with the workloads stopped by --quiesce", options: backupOptions{quiesce: true}},
		{name: "the backup of an upgrade under the maintenance lock", options: backupOptions{underLease: true}},
		{name: "a backup without databases", options: backupOptions{skipDatabases: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm * get values *", out: "{}"},
				{match: "kubectl * get configmap *", out: `{"data":{"facts.json":"{}"}}`},
			})
			options := tt.options
			options.output = filepath.Join(t.TempDir(), "backup")
			options.recipient = filepath.Join(t.TempDir(), "missing.pem")
			var stderr bytes.Buffer
			k := &kube{namespace: "nullify", release: "nullify", stdout: new(bytes.Buffer), stderr: &stderr}

			err := backup(t.Context(), k, options)

			require.ErrorIs(t, err, ErrInvalidOption)
			require.Equal(t, tt.want, strings.Contains(stderr.String(), "add --quiesce"))
		})
	}
}

func TestQuiescedBackupDumpsWhileTheWorkloadsAreStopped(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const facts = `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":1,\"databases\":[\"nullify\",\"temporal\"]}"}}`
	const running = `{"items":[{"metadata":{"name":"nullify-api"},"spec":{"replicas":2,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	const stopped = `{"items":[{"metadata":{"name":"nullify-api","annotations":{"` + replicasAnnotation + `":"2"}},"spec":{"replicas":0,"template":{"metadata":{"labels":{"nullify.io/workload":"true"}}}}}]}`
	holder := runHolder(t, "me@host/run-1")
	calls := fakeToolsWithInput(t, upgradeResponses(t, holder,
		response{match: "kubectl*get deployments*", out: running, next: stopped},
		response{match: "kubectl*get deployment/nullify-api*", out: `{"metadata":{"generation":1},"spec":{"replicas":2},"status":{"observedGeneration":1,"replicas":2,"updatedReplicas":2,"readyReplicas":2,"availableReplicas":2}}`},
		response{match: "kubectl*get configmap nullify-operator*", out: facts},
		response{match: "helm*get values*", out: `{"postgresql":{"mode":"external","external":{"host":"app.test","hosts":{"runtime":"runtime.test"}}},"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`},
		response{match: "kubectl*get deployment nullify-api*", out: apiTemplate},
		response{match: "kubectl*exec * pg-tool dump *", out: "dump"},
	))
	fixture, _ := backupFixture(t)
	o := backupOptions{chart: chartSource{ref: chartArchive(t, map[string]string{"export-secrets.sh": exportScript})}, recipient: filepath.Join(fixture, "cert.pem"),
		output: filepath.Join(t.TempDir(), "backup"), timeout: "45m", quiesce: true}
	k := testKube()

	err := quiescedBackup(t.Context(), k, o)

	require.ErrorIs(t, err, nil, "%s", k.stderr.(*bytes.Buffer).String())
	require.Contains(t, k.stdout.(*bytes.Buffer).String(), "2 databases, without the runtime database on runtime.test\n")
	phases := slices.DeleteFunc(loggedCalls(t, calls), func(call string) bool {
		return !strings.Contains(call, "patch deployment/nullify-api") && !strings.Contains(call, "pg-tool dump")
	})
	require.Greater(t, len(phases), 2, "%v", phases)
	require.Contains(t, phases[0], "patch deployment/nullify-api", "the workloads stop first")
	require.Contains(t, phases[1], "pg-tool dump")
	require.Contains(t, phases[len(phases)-1], "patch deployment/nullify-api", "the workloads start after the dumps")
}

// TestQuiescedBackupChecksTheTargetBeforeTheWorkloadsStop refuses a backup
// that cannot be written before it stops the service.
func TestQuiescedBackupChecksTheTargetBeforeTheWorkloadsStop(t *testing.T) {
	fixture, _ := backupFixture(t)
	full := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(full, "old"), []byte("x"), 0o600))
	tests := []struct {
		name      string
		recipient string
		output    string
		wantErr   error
	}{
		{name: "a recipient that is not a certificate", recipient: filepath.Join(fixture, "missing.pem"), output: filepath.Join(t.TempDir(), "backup"), wantErr: ErrInvalidOption},
		{name: "a folder that is not empty", recipient: filepath.Join(fixture, "cert.pem"), output: full, wantErr: ErrOutputExists},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "helm*get values*", out: `{}`},
				{match: "kubectl*get configmap nullify-operator*", out: `{"metadata":{"name":"nullify-operator"},"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":1,\"databases\":[\"nullify\"]}"}}`}})
			o := backupOptions{recipient: tt.recipient, output: tt.output, timeout: "45m", quiesce: true}

			err := quiescedBackup(t.Context(), testKube(), o)

			require.ErrorIs(t, err, tt.wantErr)
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "lease")
		})
	}
}
