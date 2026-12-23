package operator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"gopkg.in/yaml.v3"
)

type backupOptions struct {
	chart         chartSource
	recipient     string
	output        string
	skipDatabases bool
	// skipVulnDatabase leaves the vulnerability database out of the dumps.
	skipVulnDatabase bool
	// skipFlag is the flag that leaves out the database dumps (default
	// --skip-databases).
	skipFlag  string
	inCluster bool
	timeout   string
	// underLease is true when the caller holds the maintenance Lease.
	underLease bool
	// quiesce stops the workloads for the time of the backup.
	quiesce bool
	// stopImport accepts that quiesce stops the first vulnerability data
	// import.
	stopImport bool
}

// backupManifest is release.json of a backup directory.
type backupManifest struct {
	Release      string    `json:"release"`
	Namespace    string    `json:"namespace"`
	Context      string    `json:"context"`
	Revision     int       `json:"revision"`
	Chart        string    `json:"chart"`
	ChartVersion string    `json:"chartVersion"`
	AppVersion   string    `json:"appVersion"`
	CreatedAt    time.Time `json:"createdAt"`
	Databases    []string  `json:"databases"`
}

// secretsFile is the key Secrets of the release in a backup directory,
// encrypted by the chart's export-secrets.sh to the operator's certificate.
const secretsFile = "secrets.cms"

// bucketsFile names the buckets whose files the backup does not hold.
const bucketsFile = "buckets.json"

// backupBuckets is buckets.json: the object store content the operator backs
// up with the store's own tooling.
type backupBuckets struct {
	Endpoint     string            `json:"endpoint"`
	Region       string            `json:"region"`
	Buckets      map[string]string `json:"buckets"`
	BackupBucket string            `json:"backupBucket,omitempty"`
}

// backup writes a local backup directory of the release, or runs the chart's
// backup CronJob once.
func backup(ctx context.Context, k *kube, o backupOptions) (err error) {
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	if err := checkBackupMode(values, o, o.skipDatabasesFlag()); err != nil {
		return err
	}
	if !o.underLease {
		if _, err := checkNoActiveRun(ctx, k, time.Now()); err != nil {
			return err
		}
	}
	leftOut := ""
	if server := values.runtimeServer(); server != "" && (!o.skipDatabases || values.postgresTokenAuth()) {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s. %s\n", runtimeServerNote(server), runtimeCopyAdvice(values, o.output))
		leftOut = ", without the runtime database on " + server
	}
	if o.inCluster {
		return backupInCluster(ctx, k, values, o.timeout)
	}
	if !o.skipDatabases && !o.underLease && !o.quiesce {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: %s\n", runningBackupWarning(k.release))
	}
	if err := checkBackupTarget(ctx, o); err != nil {
		return err
	}
	staging, createdOutput, err := stageBackup(o.output)
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := os.RemoveAll(staging); cleanupErr != nil {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: remove backup staging directory %s: %v\n", staging, cleanupErr)
		}
		if err != nil && createdOutput {
			if cleanupErr := removeEmptyBackupOutput(filepath.Dir(staging)); cleanupErr != nil {
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %v\n", cleanupErr)
			}
		}
	}()
	databases := filepath.Join(staging, "databases")
	if err := os.Mkdir(databases, 0o700); err != nil {
		return fmt.Errorf("create database dump directory: %w", err)
	}

	manifest, err := releaseManifest(ctx, k)
	if err != nil {
		return err
	}
	userValues, err := k.helm(ctx, "get", "values", k.release, "--output", "yaml")
	if err != nil {
		return fmt.Errorf("read values of release %s: %w", k.release, err)
	}
	if err := writePrivate(filepath.Join(staging, "values.yaml"), userValues); err != nil {
		return err
	}

	dir, cleanup, err := chartScripts(ctx, k, o.chart)
	if err != nil {
		return err
	}
	defer cleanup()
	secretsPath := filepath.Join(staging, secretsFile)
	if err := runChartScript(ctx, k, dir, "export-secrets.sh", k.release, k.namespace, o.recipient, secretsPath); err != nil {
		return fmt.Errorf("export the key Secrets: %w", err)
	}
	if err := os.Chmod(secretsPath, 0o600); err != nil {
		return fmt.Errorf("restrict permissions on %s: %w", secretsFile, err)
	}
	buckets := backupBuckets{Endpoint: values.facts.Blob.Endpoint, Region: values.facts.Blob.Region, Buckets: values.facts.Blob.Buckets}
	if values.Advanced.Backup.Enabled {
		buckets.BackupBucket = values.Advanced.Backup.Bucket
	}
	if err := writeJSON(filepath.Join(staging, bucketsFile), buckets); err != nil {
		return err
	}
	if !o.skipDatabases {
		names, left := dumpedDatabases(values, o)
		if left != "" {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s\n", vulnDatabaseNote(left))
		}
		manifest.Databases, err = dumpDatabases(ctx, k, values, names, databases, o.skipDatabasesFlag())
		if err != nil {
			return err
		}
	}
	if err := writeJSON(filepath.Join(staging, "release.json"), manifest); err != nil {
		return err
	}
	if err := writeChecksums(staging); err != nil {
		return err
	}

	if err := publishBackup(o.output, staging); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(k.stdout, "backup of release %s revision %d written to %s: key Secrets encrypted to %s, %d databases%s\n",
		k.release, manifest.Revision, o.output, o.recipient, len(manifest.Databases), leftOut)
	_, _ = fmt.Fprintln(k.stdout, "The database dumps are not encrypted: store the directory encrypted. Back up the buckets in "+
		"buckets.json with the object store's own tooling, and keep the Secrets you supplied (AI key, SCM, OIDC) yourself.")
	return nil
}

// runningBackupWarning says that the dumps of a running release do not agree
// with each other, unless its workloads are stopped.
func runningBackupWarning(release string) string {
	return fmt.Sprintf("unless the workloads of release %s are stopped (nullify selfhosted maintenance on), the backup dumps the databases one after the other while it runs. "+
		"The dumps of the app and Temporal databases are then not consistent with each other, and a restore can leave workflows and app records out of step. "+
		"For a consistent backup, add --quiesce: it stops the workloads for the time of the backup", release)
}

// quiescedBackup stops the workloads under the maintenance lock, writes the
// local backup and starts the workloads again, so that the dumps of the
// databases agree with each other.
func quiescedBackup(ctx context.Context, k *kube, o backupOptions) error {
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	if err := checkBackupMode(values, o, o.skipDatabasesFlag()); err != nil {
		return err
	}
	if err := checkBackupTarget(ctx, o); err != nil {
		return err
	}
	if err := refuseLostKeys(ctx, k, values); err != nil {
		return err
	}
	if err := refuseUnfinished(ctx, k); err != nil {
		return err
	}
	if !o.stopImport {
		if err := refuseRunningImport(ctx, k); err != nil {
			return err
		}
	}

	sig := catchSignals(ctx, k.stderr, operationBackup)
	defer sig.stop()
	cleanup := sig.cleanup
	j, err := openWindow(cleanup, k, operationBackup)
	if err != nil {
		return err
	}
	o.underLease = true
	err = runHeld(sig, k, j.Holder, operationBackup, func(ctx context.Context) error {
		if err := runStep(cleanup, k, j, stepQuiesce, func() error { return quiesce(ctx, k, values, o.timeout) }); err != nil {
			return err
		}
		return runStep(cleanup, k, j, stepBackup, func() error { return backup(ctx, k, o) })
	})
	return endQuiescedBackup(cleanup, k, j, o, err)
}

// endQuiescedBackup starts the workloads again after a backup, also after one
// that failed or was interrupted with backupErr, closes the journal and frees
// the Lease. When the workloads do not start, the Lease stays and the error
// names the command that starts them.
func endQuiescedBackup(ctx context.Context, k *kube, j *journal, o backupOptions, backupErr error) error {
	timeout := o.timeout
	if backupErr != nil {
		timeout = cleanupTimeout(o.timeout)
		j.Error = backupErr.Error()
	}
	if lost := checkHolder(ctx, k, j.Holder); errors.Is(lost, ErrLeaseLost) {
		backupErr = errors.Join(backupErr, lost)
	}

	if !errors.Is(backupErr, ErrLeaseLost) {
		held, stopLease := holdLease(ctx, k, j.Holder, operationBackup)
		err := errors.Join(resumeWorkloads(held, k, timeout), stopLease())
		if err != nil && !errors.Is(err, ErrLeaseLost) {
			j.State = journalHeld
			j.record(stepResume, stepFailed, err.Error(), time.Now())
			return errors.Join(backupErr, lockKept{fmt.Errorf("start the workloads again: %w. Release %s can be stopped and keeps the maintenance lock: run %s", err, k.release, startAndUnlock)},
				j.save(ctx, k, time.Now()))
		}
		backupErr = errors.Join(backupErr, err)
	}
	if errors.Is(backupErr, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock. Do not use a backup in %s: workloads can have run while it was made", backupErr, o.output)
	}

	j.State = journalDone
	if backupErr != nil {
		j.State = journalAborted
		backupErr = fmt.Errorf("%w; release %s runs again", backupErr, k.release)
	}
	j.record(stepResume, stepDone, "", time.Now())
	if err := errors.Join(j.save(ctx, k, time.Now()), releaseLease(ctx, k, j.Holder)); err != nil {
		return errors.Join(backupErr, lockKept{fmt.Errorf("%w. The workloads of release %s run, but the maintenance lock can still say that the backup runs: run %s", err, k.release, startAndUnlock)})
	}
	return backupErr
}

// skipDatabasesFlag is the flag that leaves out the database dumps.
func (o backupOptions) skipDatabasesFlag() string {
	return firstNonEmpty(o.skipFlag, "--skip-databases")
}

// dumpedDatabases returns the databases that a local backup dumps. With
// skipVulnDatabase it leaves out the vulnerability database and also returns
// its name.
func dumpedDatabases(values *chartValues, o backupOptions) ([]string, string) {
	names := values.facts.Databases
	vuln := values.Advanced.PostgreSQL.Databases.VulnDatabase
	if !o.skipVulnDatabase || vuln == "" || !slices.Contains(names, vuln) {
		return names, ""
	}
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name == vuln }), vuln
}

// vulnDatabaseNote tells that the backup leaves out the vulnerability
// database and what that means for a rollback.
func vulnDatabaseNote(database string) string {
	return fmt.Sprintf("the backup leaves out the vulnerability database %s: the vulnerability data snapshot or import makes it again. "+
		"A rollback to this backup keeps that database as the upgrade leaves it. To include it, pass --backup-include-vuln-database", database)
}

func checkBackupMode(values *chartValues, options backupOptions, skipFlag string) error {
	if values.facts.ReadonlyPostgres.TokenAuth && (options.inCluster || !options.skipDatabases) {
		return fmt.Errorf("%w: the CLI cannot dump a database that signs in with cloud tokens. %s. Then use a local backup with %s to save only the release values and key Secrets", ErrInvalidOption, snapshotStep(values.facts.PostgresHost), skipFlag)
	}
	if !options.inCluster && !options.skipDatabases {
		return checkDatabaseLayout(values)
	}
	return nil
}

func checkDatabaseLayout(values *chartValues) error {
	hosts := values.PostgreSQL.External.Hosts
	split := values.UsesExternalPostgres() && (hosts.VulnDatabase != "" || hosts.Temporal != "")
	db := values.Advanced.PostgreSQL.Databases
	names := values.facts.Databases
	if split && (db.App == "" || db.VulnDatabase == "" || !slices.Contains(names, db.App) || !slices.Contains(names, db.VulnDatabase)) {
		return fmt.Errorf("%w: the release database list does not match the split PostgreSQL configuration. Use provider snapshots", ErrInvalidOption)
	}
	for i, name := range names {
		if slices.Contains(names[:i], name) {
			return fmt.Errorf("%w: more than one database uses dump name %q. Use provider snapshots", ErrInvalidOption, name)
		}
		if split && name != db.App && name != db.VulnDatabase && name != db.Temporal && name != db.TemporalVisibility {
			return fmt.Errorf("%w: no PostgreSQL server mapping for database %q. Use provider snapshots", ErrInvalidOption, name)
		}
	}
	return nil
}

// runtimeServerFact tells what a backup of a release with a separate server of
// the runtime tables does not hold.
func runtimeServerFact(server string) string {
	return fmt.Sprintf("the backup does not hold the runtime database on %s (postgresql.external.hosts.runtime). "+
		"That database has the key rings of a key rotation (advanced.keys.rings): without them, nobody can read the credentials that they encrypt", server)
}

// runtimeServerNote tells what a backup, restore or rollback does not do for
// the database of the runtime tables on server. The dumps leave it out, so a
// restore does not replay its queues and sessions, and never puts older key
// rings over the live ones.
func runtimeServerNote(server string) string {
	return runtimeServerFact(server) + ". A restore or rollback keeps its key rings, queues and sessions and the schema of the newest migrations, which the earlier release must read. " +
		"Load a copy of that database only when that server is lost, never in a normal rollback: older key rings cannot read newer credentials"
}

// runtimeRestoreNote is runtimeServerNote for a restore. A release that is not
// installed can get a new runtime server, which has no key rings.
func runtimeRestoreNote(server string, installed bool) string {
	if installed {
		return runtimeServerNote(server)
	}
	return fmt.Sprintf("the backup does not hold the runtime database of its installation, and this restore uses the one on %s (postgresql.external.hosts.runtime). "+
		"That database has the key rings of a key rotation (advanced.keys.rings): without them, nobody can read the credentials that they encrypt. "+
		"If %s is a new server and advanced.keys.rings is not empty, load the table runtime_params of the dump of the old runtime database into it when the migration Job of this restore is complete, and restart the workloads. "+
		"Never load it into a server that still has its key rings", server, server)
}

// runtimeCopyAdvice tells how to save what runtimeServerNote names, next to the
// backup in dir.
func runtimeCopyAdvice(values *chartValues, dir string) string {
	const when = "directly after each backup, and before you start an upgrade, and keep it together with the backup"
	external := values.PostgreSQL.External
	if values.postgresTokenAuth() {
		return "Take a provider snapshot of that server " + when
	}

	mode := firstNonEmpty(external.SSLMode, "verify-full")
	connection := "host=" + conninfoValue(external.Hosts.Runtime) + " port=" + conninfoValue(firstNonEmpty(string(external.Port), "5432")) +
		" user=" + conninfoValue(firstNonEmpty(external.OwnerUser, "postgres")) + " dbname=" + conninfoValue(firstNonEmpty(values.Advanced.PostgreSQL.Databases.App, "nullify")) +
		" sslmode=" + conninfoValue(mode)
	var files []string
	if strings.HasPrefix(mode, "verify-") {
		connection += " sslrootcert=server-ca.pem"
		files = append(files, "server-ca.pem is the CA certificate of the server")
	}
	if external.ClientCertSecret != "" {
		connection += " sslcert=client.crt sslkey=client.key"
		files = append(files, "client.crt and client.key are tls.crt and tls.key of Secret "+external.ClientCertSecret)
	}

	advice := "Make a dump of that database " + when + ". Run this on a machine that reaches the server, with the pg_dump of the PostgreSQL major version of the server"
	if len(files) > 0 {
		advice += " (" + strings.Join(files, "; ") + ")"
	}
	return fmt.Sprintf("%s. It asks for the password: pg_dump --format=custom --file=%s --dbname=%s", advice, shellWord(runtimeDumpFile(dir)), shellWord(connection))
}

// runtimeDumpFile is the file next to the backup in dir for the dump of the
// runtime database.
func runtimeDumpFile(dir string) string {
	if dir == "" {
		return "nullify-runtime.dump"
	}
	if absolute, err := filepath.Abs(dir); err == nil {
		dir = absolute
	}
	return filepath.Clean(dir) + "-runtime.dump"
}

// conninfoValue quotes value for a libpq connection string.
func conninfoValue(value string) string {
	if !strings.ContainsAny(value, ` '\`) {
		return value
	}
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}

// savedValues returns the values that the backup in dir holds.
func savedValues(dir string) (*chartValues, error) {
	data, err := os.ReadFile(filepath.Join(dir, "values.yaml"))
	if err != nil {
		return nil, fmt.Errorf("read the values of the backup: %w", err)
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode the values of the backup: %w", err)
	}
	return decodeValues(raw)
}

func databaseArgs(values *chartValues, database string) []string {
	args := []string{"--dbname=" + database}
	if host := databaseHost(values, database); host != "" {
		args = append(args, "--host="+host)
	}
	return args
}

// databaseHost is the server of a database that does not use the default
// server of the release.
func databaseHost(values *chartValues, database string) string {
	if !values.UsesExternalPostgres() {
		return ""
	}

	hosts := values.PostgreSQL.External.Hosts
	db := values.Advanced.PostgreSQL.Databases
	switch database {
	case db.App:
		return ""
	case db.VulnDatabase:
		return hosts.VulnDatabase
	case db.Temporal, db.TemporalVisibility:
		return hosts.Temporal
	}
	return ""
}

// dumpScript dumps the database $1. pg-tool takes the PostgreSQL client of the
// server version. The schema-runner image of an earlier release does not have
// it, only one client, which refuses a newer server.
const dumpScript = `if command -v pg-tool >/dev/null; then exec pg-tool dump "$1" --format=custom; fi; ` +
	`exec pg_dump --format=custom --dbname="$1"`

// databaseScript is the toolbox command that runs script for database on its
// server, with the name of the database as $1 and args after it.
func databaseScript(script string, values *chartValues, database string, args ...string) []string {
	command := append([]string{"sh", "-c", script, "sh", database}, args...)
	if host := databaseHost(values, database); host != "" {
		command = append([]string{"env", "PGHOST=" + host}, command...)
	}
	return asDatabaseOwner(values, database, command)
}

// The environment of the toolbox that holds the login of the Temporal role.
const (
	temporalUserEnv     = "NULLIFY_TEMPORAL_PGUSER"
	temporalPasswordEnv = "NULLIFY_TEMPORAL_PGPASSWORD"
)

// temporalLoginScript runs its arguments with the login of the Temporal role.
// A Secret without its password leaves the login of the owner role.
const temporalLoginScript = `if [ -n "$` + temporalPasswordEnv + `" ]; then export PGUSER="$` + temporalUserEnv + `" PGPASSWORD="$` + temporalPasswordEnv + `"; fi; exec "$@"`

// asDatabaseOwner is the toolbox command that runs command with the login of
// the role that owns the tables of database. On an external server the owner
// role of the release cannot read or replace the Temporal tables, unless it is
// a superuser: it is not a member of the Temporal role.
func asDatabaseOwner(values *chartValues, database string, command []string) []string {
	if user, _ := values.temporalLogin(); user == "" || !slices.Contains(temporalDatabases(values), database) {
		return command
	}
	return append([]string{"sh", "-c", temporalLoginScript, "sh"}, command...)
}

// temporalLogin returns the role of the Temporal databases on an external
// server and the Secret with its password. It is empty for a server in the
// cluster, whose owner role is a superuser.
func (v *chartValues) temporalLogin() (user, secret string) {
	if !v.UsesExternalPostgres() {
		return "", ""
	}
	login := v.Advanced.Temporal.PostgreSQL
	user = firstNonEmpty(login.User, v.Advanced.PostgreSQL.Roles.Temporal)
	secret = firstNonEmpty(login.ExistingSecret, v.PostgreSQL.External.ExistingSecret)
	if user == "" || secret == "" {
		return "", ""
	}
	return user, secret
}

// checkBackupTarget refuses a backup directory or recipient that cannot take
// a backup. It writes nothing, so a command can call it before its first
// change.
func checkBackupTarget(ctx context.Context, o backupOptions) error {
	if o.output == "" || o.recipient == "" {
		return fmt.Errorf("%w: --dir is required (or --in-cluster), and --recipient too when setup kept no backup certificate in the cluster", ErrInvalidOption)
	}
	if entries, err := os.ReadDir(o.output); err == nil && len(entries) > 0 {
		return fmt.Errorf("%w: %s is not empty", ErrOutputExists, o.output)
	}
	if _, err := capture(ctx, nil, "openssl x509", "openssl", "x509", "-in", o.recipient, "-noout"); err != nil {
		return fmt.Errorf("%w: --recipient %s is not a readable certificate (PEM): %w", ErrInvalidOption, o.recipient, err)
	}
	return nil
}

func stageBackup(output string) (string, bool, error) {
	output = filepath.Clean(output)
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return "", false, fmt.Errorf("create parent of backup directory: %w", err)
	}
	err := os.Mkdir(output, 0o700)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return "", false, fmt.Errorf("create backup directory: %w", err)
	}
	createdOutput := err == nil

	staging := filepath.Join(output, ".nullify-backup")
	if err := os.Mkdir(staging, 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", false, fmt.Errorf("%w: a backup already holds %s", ErrOutputExists, output)
		}
		if createdOutput {
			err = errors.Join(err, removeEmptyBackupOutput(output))
		}
		return "", false, fmt.Errorf("create backup staging directory: %w", err)
	}
	return staging, createdOutput, nil
}

func removeEmptyBackupOutput(output string) error {
	err := syscall.Rmdir(output)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	entries, readErr := os.ReadDir(output)
	if readErr == nil && len(entries) > 0 {
		return nil
	}
	return fmt.Errorf("remove empty backup directory %s: %w", output, err)
}

func publishBackup(output, staging string) error {
	entries, err := os.ReadDir(output)
	if err != nil {
		return fmt.Errorf("read backup directory: %w", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(staging) {
		return fmt.Errorf("%w: %s changed during backup", ErrOutputExists, output)
	}

	planned := []string{"values.yaml", secretsFile, bucketsFile}
	dumps, err := os.ReadDir(filepath.Join(staging, "databases"))
	if err != nil {
		return fmt.Errorf("read staged database dumps: %w", err)
	}
	for _, dump := range dumps {
		planned = append(planned, filepath.Join("databases", dump.Name()))
	}
	planned = append(planned, checksumsFile, "release.json")

	databases := filepath.Join(output, "databases")
	if err := os.Mkdir(databases, 0o700); err != nil {
		return fmt.Errorf("create backup database directory: %w", err)
	}
	for i, name := range planned {
		if err := publishBackupFile(staging, output, name); err != nil {
			for _, published := range planned[:i] {
				if moveErr := os.Rename(filepath.Join(output, published), filepath.Join(staging, published)); moveErr != nil {
					err = errors.Join(err, fmt.Errorf("withdraw backup %s: %w", published, moveErr))
				}
			}
			if removeErr := os.Remove(databases); removeErr != nil {
				err = errors.Join(err, fmt.Errorf("remove backup database directory: %w", removeErr))
			}
			return err
		}
	}
	return nil
}

func publishBackupFile(staging, output, name string) error {
	target := filepath.Join(output, name)
	placeholder, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s appeared during backup", ErrOutputExists, target)
		}
		return fmt.Errorf("reserve backup file %s: %w", name, err)
	}

	if err := placeholder.Close(); err != nil {
		return fmt.Errorf("close backup file %s: %w", name, errors.Join(err, os.Remove(target)))
	}
	if err := os.Rename(filepath.Join(staging, name), target); err != nil {
		return fmt.Errorf("publish backup %s: %w", name, errors.Join(err, os.Remove(target)))
	}
	return nil
}

func releaseManifest(ctx context.Context, k *kube) (backupManifest, error) {
	metadata, err := readReleaseMetadata(ctx, k)
	if err != nil {
		return backupManifest{}, fmt.Errorf("read release %s: %w", k.release, err)
	}
	kubeContext, err := k.contextName(ctx)
	if err != nil {
		return backupManifest{}, err
	}
	return backupManifest{
		Release:      k.release,
		Namespace:    k.namespace,
		Context:      kubeContext,
		Revision:     metadata.Revision,
		Chart:        metadata.Chart,
		ChartVersion: metadata.Version,
		AppVersion:   metadata.AppVersion,
		CreatedAt:    time.Now().UTC(),
	}, nil
}

// dumpAttempts is how many times a backup tries the dump of one database. A
// long dump through the Kubernetes API can stop when the API server resets
// the connection.
const dumpAttempts = 3

// dumpRetryDelay is the time between the attempts of one dump.
var dumpRetryDelay = 5 * time.Second

// dumpDatabases streams pg_dump of each database from a toolbox Pod into
// local files. skipFlag is the flag that the error of a failed dump names.
func dumpDatabases(ctx context.Context, k *kube, values *chartValues, databases []string, dir, skipFlag string) ([]string, error) {
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return nil, err
	}
	defer box.stop(ctx)

	asked := map[string]bool{}
	for _, database := range databases {
		if host := databaseHost(values, database); !asked[host] {
			if err := box.waitDatabase(ctx, values, database); err != nil {
				return nil, fmt.Errorf("%w. To take the backup without the database dumps, pass %s and take a provider snapshot of the databases first", err, skipFlag)
			}
			asked[host] = true
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: dumping database %s\n", database)
		if err := dumpDatabase(ctx, box, values, database, filepath.Join(dir, database+".dump")); err != nil {
			return nil, fmt.Errorf("dump database %s: %w. To take the backup without the database dumps, pass %s and take a provider snapshot of the databases first", database, err, skipFlag)
		}
	}
	return databases, nil
}

// dumpDatabase writes pg_dump of one database to path. It tries again when
// the dump stops, up to dumpAttempts times.
func dumpDatabase(ctx context.Context, box *toolbox, values *chartValues, database, path string) error {
	command := databaseScript(dumpScript, values, database)
	flag := os.O_CREATE | os.O_EXCL | os.O_WRONLY
	var err error
	for attempt := 1; attempt <= dumpAttempts; attempt++ {
		if attempt > 1 {
			_, _ = fmt.Fprintf(box.k.stderr, "nullify selfhosted: the dump of database %s stopped: %v; trying again (attempt %d of %d)\n", database, err, attempt, dumpAttempts)
			if sleepErr := sleep(ctx, dumpRetryDelay); sleepErr != nil {
				return errors.Join(err, sleepErr)
			}
			flag = os.O_TRUNC | os.O_WRONLY
		}
		file, openErr := os.OpenFile(path, flag, 0o600)
		if openErr != nil {
			return fmt.Errorf("create %s: %w", path, openErr)
		}
		dumpErr := box.execStream(ctx, nil, file, "dump of database "+database, dumpStalled, command...)
		closeErr := file.Close()
		if err = errors.Join(dumpErr, closeErr); err == nil {
			break
		}
		if ctx.Err() != nil {
			return err
		}
	}
	if err != nil {
		return fmt.Errorf("%d attempts failed, the last with: %w", dumpAttempts, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("check dump %s: %w", path, err)
	}
	if info.Size() == 0 {
		return fmt.Errorf("%w: the dump is empty", ErrCommand)
	}
	return nil
}

// backupInCluster runs each backup that the release takes by itself once: the
// chart's backup CronJob and the base backup of CloudNativePG.
func backupInCluster(ctx context.Context, k *kube, values *chartValues, timeout string) error {
	cnpg := values.UsesCNPG()
	if !values.Advanced.Backup.Enabled && !cnpg {
		return fmt.Errorf("%w: --in-cluster needs advanced.backup.enabled or postgresql.mode cloudnativepg in the release values", ErrInvalidOption)
	}
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return fmt.Errorf("%w: --timeout %q: %w", ErrInvalidOption, timeout, err)
	}
	if cnpg {
		if err := runCNPGBackup(ctx, k, limit); err != nil {
			return err
		}
	}
	if values.Advanced.Backup.Enabled {
		return runBackupCronJob(ctx, k, values, limit)
	}
	return nil
}

// runBackupCronJob starts a Job from the chart's backup CronJob and waits for
// it.
func runBackupCronJob(ctx context.Context, k *kube, values *chartValues, limit time.Duration) error {
	job := name(k.release, "backup-manual-"+strconv.FormatInt(time.Now().Unix(), 10))
	if _, err := k.kubectlIn(ctx, "create", "job", job, "--from=cronjob/"+name(k.release, "backup")); err != nil {
		return fmt.Errorf("start backup Job: %w", err)
	}
	if err := waitJob(ctx, k, job, limit); err != nil {
		_ = k.kubectlStream(ctx, nil, k.stdout, "logs", "job/"+job, "--all-containers", "--prefix", "--tail=100")
		err = deleteBlockedJob(ctx, k, job, err)
		return fmt.Errorf("backup Job %s: %w. The log above shows the cause; fix it and run the same command again", job, err)
	}
	_, _ = fmt.Fprintf(k.stdout, "backup Job %s complete; the dumps are in bucket %s under postgres/\n", job, values.Advanced.Backup.Bucket)
	return nil
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writePrivate(path, append(data, '\n'))
}

func writePrivate(path string, data []byte) error {
	if err := os.WriteFile(path, data, fs.FileMode(0o600)); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// checksumsFile lists the SHA-256 of every other file of a backup directory,
// in the format of sha256sum.
const checksumsFile = "checksums.sha256"

// backupFiles returns the files of a backup directory that the checksums
// cover, relative to the directory, in a stable order.
func backupFiles(dir string) ([]string, error) {
	files := []string{"values.yaml", secretsFile, bucketsFile, "release.json"}
	dumps, err := os.ReadDir(filepath.Join(dir, "databases"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read database dumps: %w", err)
	}
	for _, dump := range dumps {
		files = append(files, filepath.ToSlash(filepath.Join("databases", dump.Name())))
	}
	return files, nil
}

// writeChecksums writes checksums.sha256 of the files of the backup
// directory.
func writeChecksums(dir string) error {
	files, err := backupFiles(dir)
	if err != nil {
		return err
	}
	var lines strings.Builder
	for _, file := range files {
		sum, err := fileDigest(filepath.Join(dir, filepath.FromSlash(file)))
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(&lines, "%s  %s\n", sum, file)
	}
	return writePrivate(filepath.Join(dir, checksumsFile), []byte(lines.String()))
}

// verifyChecksums checks every file of checksums.sha256 and that the file
// lists every file of the backup. It returns ErrNoChecksums for a backup
// without the file.
func verifyChecksums(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, checksumsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrNoChecksums, dir)
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", checksumsFile, err)
	}
	listed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		sum, file, ok := strings.Cut(line, "  ")
		if !ok || !filepath.IsLocal(filepath.FromSlash(file)) {
			return fmt.Errorf("%w: %s line %q", ErrInvalidBackup, checksumsFile, line)
		}
		listed[file] = sum
	}
	files, err := backupFiles(dir)
	if err != nil {
		return err
	}
	for _, file := range files {
		want, ok := listed[file]
		if !ok {
			return fmt.Errorf("%w: %s does not list %s", ErrInvalidBackup, checksumsFile, file)
		}
		got, err := fileDigest(filepath.Join(dir, filepath.FromSlash(file)))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidBackup, err)
		}
		if got != want {
			return fmt.Errorf("%w: %s has sha256 %s, %s records %s", ErrInvalidBackup, file, got, checksumsFile, want)
		}
	}
	return nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// verifyBackup checks a backup directory: its files, its checksums and, with
// a cluster, that pg_restore reads the table of contents of each dump in a
// toolbox Pod of the release. It returns ErrConnectionLost, and checks no
// other dump, when the connection to the Pod fails.
func verifyBackup(ctx context.Context, k *kube, dir, secretsKey string, out io.Writer) error {
	_, err := verifyBackupReport(ctx, k, dir, secretsKey, out)
	return err
}

func verifyBackupReport(ctx context.Context, k *kube, dir, secretsKey string, out io.Writer) ([]checkResult, error) {
	r := &report{out: out}
	manifest, err := readBackup(dir, true)
	if err != nil {
		r.fail("files", err.Error())
		return r.results, r.result()
	}
	r.pass("files", fmt.Sprintf("release %s revision %d, chart %s, %s, %d databases", manifest.Release, manifest.Revision,
		firstNonEmpty(manifest.ChartVersion, "unknown"), manifest.CreatedAt.Format(time.RFC3339), len(manifest.Databases)))
	switch err := verifyChecksums(dir); {
	case errors.Is(err, ErrNoChecksums):
		r.warn("checksums", "no "+checksumsFile+" (a CLI before checksums wrote the backup)")
	case err != nil:
		r.fail("checksums", err.Error())
	default:
		r.pass("checksums", "every file matches "+checksumsFile)
	}
	switch saved, err := savedValues(dir); {
	case err != nil:
		r.fail("runtime database", err.Error())
	case saved.runtimeServer() != "" && (len(manifest.Databases) > 0 || saved.postgresTokenAuth()):
		r.warn("runtime database", runtimeServerNote(saved.runtimeServer())+". "+runtimeCopyAdvice(saved, dir))
	}
	switch secrets, key, err := openSecrets(ctx, dir, secretsKey); {
	case errors.Is(err, errNoSavedKey):
		r.warn("key Secrets", secretsFile+" was not decrypted: "+err.Error())
	case err != nil:
		r.fail("key Secrets", err.Error()+": the restore needs the private key of the backup's recipient")
	default:
		r.pass("key Secrets", fmt.Sprintf("the private key %s opens %s, which holds %d Secrets", key, secretsFile, len(secrets)))
	}
	if k == nil || len(manifest.Databases) == 0 || r.failed > 0 {
		return r.results, r.result()
	}

	values, err := installedRelease(ctx, k)
	if err != nil {
		r.fail("dumps", err.Error())
		return r.results, r.result()
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		r.fail("dumps", err.Error())
		return r.results, r.result()
	}
	defer box.stop(ctx)
	for i, database := range manifest.Databases {
		check := "dump " + database
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: checking the dump of database %s (%d of %d)\n", database, i+1, len(manifest.Databases))
		toc, err := box.dumpTOC(ctx, filepath.Join(dir, "databases", database+".dump"))
		if err != nil && ctx.Err() != nil {
			r.fail(check, "not checked: the check was stopped")
			return r.results, errors.Join(r.result(), context.Cause(ctx))
		}
		if errors.Is(err, ErrConnectionLost) {
			r.fail(check, "not checked: "+err.Error()+". This does not mean that the dump is bad: check the connection to the cluster and run nullify selfhosted backup verify again")
			return r.results, errors.Join(r.result(), ErrConnectionLost)
		}
		if err != nil {
			r.fail(check, err.Error())
			continue
		}
		entries := 0
		for _, line := range strings.Split(toc, "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, ";") && !strings.HasPrefix(line, "pg_restore:") {
				entries++
			}
		}
		if entries == 0 {
			r.fail(check, "pg_restore lists no entries")
			continue
		}
		problems, err := checkDumpTarget(ctx, box, values, database, toc)
		switch {
		case err != nil:
			r.fail(check, "not checked against the database: "+err.Error())
		case len(problems) > 0:
			r.fail(check, "a restore into this database would fail: "+strings.Join(problems, "; "))
		default:
			r.pass(check, fmt.Sprintf("pg_restore lists %d entries, and the roles, the extensions and the version of the database fit", entries))
		}
	}
	return r.results, r.result()
}

// listedBackup is one backup directory that listBackups finds.
type listedBackup struct {
	Path      string         `json:"path"`
	Checksums bool           `json:"checksums"`
	Manifest  backupManifest `json:"manifest"`
}

// listBackups returns the backup directories in dir, newest first: dir
// itself when it is a backup, else each directory in it with a release.json.
func listBackups(dir string) ([]listedBackup, error) {
	candidates := []string{dir}
	if _, err := os.Stat(filepath.Join(dir, "release.json")); err != nil {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", dir, err)
		}
		candidates = candidates[:0]
		for _, entry := range entries {
			if entry.IsDir() {
				candidates = append(candidates, filepath.Join(dir, entry.Name()))
			}
		}
	}

	backups := []listedBackup{}
	for _, path := range candidates {
		data, err := os.ReadFile(filepath.Join(path, "release.json"))
		if err != nil {
			continue
		}
		var manifest backupManifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			continue
		}
		_, sumErr := os.Stat(filepath.Join(path, checksumsFile))
		backups = append(backups, listedBackup{Path: path, Checksums: sumErr == nil, Manifest: manifest})
	}
	slices.SortFunc(backups, func(a, b listedBackup) int { return b.Manifest.CreatedAt.Compare(a.Manifest.CreatedAt) })
	return backups, nil
}

// printBackups prints the backups of listBackups as a table.
func printBackups(backups []listedBackup, dir string, out io.Writer) error {
	if len(backups) == 0 {
		_, _ = fmt.Fprintf(out, "no backups in %s\n", dir)
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CREATED\tRELEASE\tREVISION\tCHART\tDATABASES\tCHECKSUMS\tPATH")
	for _, b := range backups {
		checksums := "no"
		if b.Checksums {
			checksums = "yes"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%d\t%s\t%s\n", b.Manifest.CreatedAt.Format(time.RFC3339), b.Manifest.Release, b.Manifest.Revision,
			firstNonEmpty(b.Manifest.ChartVersion, "unknown"), len(b.Manifest.Databases), checksums, b.Path)
	}
	return w.Flush()
}
