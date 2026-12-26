package operator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// latestPoint restores everything that the archive holds.
const latestPoint = "latest"

// archiveServerValue names the folder of the PostgreSQL cluster in its archive.
const archiveServerValue = "postgresql.cloudnativepg.backup.serverName"

const (
	cnpgClusters         = "clusters.postgresql.cnpg.io"
	cnpgScheduledBackups = "scheduledbackups.postgresql.cnpg.io"
	cnpgObjectStores     = "objectstores.barmancloud.cnpg.io"
)

// walArchiveLimit is how long the archive may need for the last transactions
// before the cluster is deleted.
const walArchiveLimit = 10 * time.Minute

// archiveRestore is the record of a restore to a point in time. A repeat reads
// the same archive, although the cluster that wrote it is gone.
type archiveRestore struct {
	// Target is an RFC 3339 time or latestPoint.
	Target string `json:"target"`
	// Source is the folder of the archive that the restore reads, and Server the
	// folder of the restored cluster.
	Source string `json:"source"`
	Server string `json:"server,omitempty"`
	// First is the earliest time to which Source can go back.
	First time.Time `json:"first"`
	// LicenseState is the file of this machine with what the restore must not
	// take back. It is empty before it is saved and after it is loaded.
	LicenseState string `json:"licenseState,omitempty"`
}

// pointInTimePlan is what a restore to a point in time reads before it changes
// anything.
type pointInTimePlan struct {
	values  *chartValues
	cluster string
	archive archiveRestore
	// dead is true when no instance of the cluster answers.
	dead bool
	// replaced is true when an earlier run already deleted the cluster that wrote
	// the archive.
	replaced bool
	// newest is the end of the newest base backup, or zero.
	newest time.Time
	// manifest holds the objects that make the cluster again from the archive.
	manifest []byte
}

// parsePoint returns the target of --point-in-time in UTC.
func parsePoint(text string, now time.Time) (string, error) {
	if text == latestPoint {
		return text, nil
	}
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return "", fmt.Errorf("%w: --point-in-time %q is not %s or an RFC 3339 time such as 2026-11-30T10:00:00Z", ErrInvalidOption, text, latestPoint)
	}
	if at.After(now) {
		return "", fmt.Errorf("%w: --point-in-time %s is in the future", ErrInvalidOption, text)
	}
	return at.UTC().Format(time.RFC3339Nano), nil
}

// archiveServer returns a new folder name for a cluster in its archive: a
// cluster cannot write to the folder of another one.
func archiveServer(release string, now time.Time) string {
	return name(release, "pg") + "-" + now.UTC().Format("20060102t150405z")
}

// archiveFolder returns the folder of the cluster of the release in its archive.
func (v *chartValues) archiveFolder(release string) string {
	return firstNonEmpty(v.PostgreSQL.CloudNativePG.Backup.ServerName, name(release, "pg"))
}

// newArchiveArgs are the helm values of a release with CloudNativePG that a restore
// makes: its database is new, gets the data from the backup and starts the archive
// server.
func (v *chartValues) newArchiveArgs(server string) []string {
	args := []string{"--set-string", archiveServerValue + "=" + server}
	if v.PostgreSQL.CloudNativePG.Recovery.SourceDestinationPath != "" {
		for _, key := range []string{"sourceDestinationPath", "sourceServerName", "targetTime"} {
			args = append(args, "--set-string", "postgresql.cloudnativepg.recovery."+key+"=")
		}
	}
	return args
}

// cnpgObjectStore is the part of an ObjectStore of the Barman Cloud plugin that
// tells how far back an archive goes.
type cnpgObjectStore struct {
	Status struct {
		ServerRecoveryWindow map[string]struct {
			FirstRecoverabilityPoint *time.Time `json:"firstRecoverabilityPoint"`
		} `json:"serverRecoveryWindow"`
	} `json:"status"`
}

// archiveWindow returns the earliest time that the archive of a cluster can
// restore, and the end of its newest base backup. Both are zero without a
// completed base backup. A backup from before the cluster was made is in the
// folder of an earlier cluster.
func archiveWindow(server string, store cnpgObjectStore, cluster cnpgCluster, backups []cnpgBackup) (first, newest time.Time) {
	for _, b := range backups {
		if b.Spec.Cluster.Name != cluster.Metadata.Name || b.Status.Phase != cnpgBackupCompleted || b.Metadata.CreationTimestamp.Before(cluster.Metadata.CreationTimestamp) {
			continue
		}
		ended := b.endedAt()
		if first.IsZero() || ended.Before(first) {
			first = ended
		}
		if ended.After(newest) {
			newest = ended
		}
	}
	if window := store.Status.ServerRecoveryWindow[server]; window.FirstRecoverabilityPoint != nil {
		first = *window.FirstRecoverabilityPoint
	}
	return first, newest
}

// planPointInTime reads the release and its archive. It changes nothing. prior is the journal of an earlier run of the same
// restore that did not finish, or nil.
func planPointInTime(ctx context.Context, k *kube, o restoreOptions, prior *journal, now time.Time) (*pointInTimePlan, error) {
	record, err := restoreRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	if record != recordHelm {
		return nil, pointInTimeNeedsHelm(k, record)
	}
	p := &pointInTimePlan{cluster: name(k.release, "pg")}
	if p.values, err = installedRelease(ctx, k); err != nil {
		return nil, err
	}
	path := p.values.postgresArchive()
	if path == "" {
		return nil, fmt.Errorf("%w: --point-in-time needs postgresql.mode cloudnativepg, whose archive the CLI reads. For another server, use the point-in-time recovery of your provider and then nullify selfhosted migrate reset-runtime. Nothing changed", ErrInvalidOption)
	}
	if sql := p.values.facts.LicenseStateSQL; sql.Keep == "" || sql.Merge == "" {
		return nil, fmt.Errorf("%w: the chart of release %s has no SQL that keeps the licence state in a restore. Upgrade the chart first. Nothing changed", ErrInvalidOption, k.release)
	}

	var cluster cnpgCluster
	if err := k.getJSON(ctx, &cluster, cnpgClusters, p.cluster); err != nil && !strings.Contains(err.Error(), "NotFound") {
		return nil, fmt.Errorf("read the PostgreSQL cluster %s: %w. Nothing changed", p.cluster, err)
	}
	p.dead = cluster.Status.ReadyInstances == 0
	if prior.unfinished() && prior.Archive != nil {
		p.archive, p.replaced = *prior.Archive, prior.LoadStarted
	} else {
		p.archive.Source = p.values.archiveFolder(k.release)
		var backups cnpgBackupList
		if err := k.getJSON(ctx, &backups, "backups.postgresql.cnpg.io"); err != nil {
			return nil, fmt.Errorf("read the base backups: %w. Nothing changed", err)
		}
		var store cnpgObjectStore
		if err := k.getJSON(ctx, &store, cnpgObjectStores, p.cluster+"-archive"); err != nil {
			return nil, fmt.Errorf("read the archive of the PostgreSQL cluster: %w. Nothing changed", err)
		}
		cluster.Metadata.Name = p.cluster
		p.archive.First, p.newest = archiveWindow(p.archive.Source, store, cluster, backups.Items)
	}
	p.archive.Target = o.pointInTime
	if err := p.archive.checkTarget(path); err != nil {
		return nil, err
	}

	p.archive.Server = archiveServer(k.release, now)
	return p, nil
}

// checkTarget refuses a time to which the archive cannot go back. PostgreSQL finds
// that only after the cluster is deleted.
func (a archiveRestore) checkTarget(path string) error {
	if a.First.IsZero() {
		return fmt.Errorf("%w: the archive %s in %s has no completed base backup, so nothing can be restored from it. nullify selfhosted health shows the cause. Nothing changed", ErrInvalidBackup, a.Source, path)
	}
	at, err := time.Parse(time.RFC3339, a.Target)
	if a.Target != latestPoint && err == nil && at.Before(a.First) {
		return fmt.Errorf("%w: the archive %s in %s goes back to %s, and --point-in-time is before that. Nothing changed", ErrInvalidOption, a.Source, path, a.First.UTC().Format(time.RFC3339))
	}
	return nil
}

// pointInTimeNeedsHelm tells how to go back to a point in time without a release
// that helm knows.
func pointInTimeNeedsHelm(k *kube, record installRecord) error {
	if record != recordFacts {
		return fmt.Errorf("%w: %s in namespace %s. --point-in-time restores the database of an installed release. On a new cluster, use nullify selfhosted restore --from <backup folder>", ErrReleaseMissing, k.release, k.namespace)
	}
	return fmt.Errorf("%w: helm does not know release %s, so the CLI cannot render its database. Do it from Git: run nullify selfhosted maintenance on --apply, set postgresql.cloudnativepg.recovery.sourceDestinationPath to the path of the archive, "+
		"recovery.sourceServerName to its present folder, recovery.targetTime and a new backup.serverName, delete the Cluster %s, sync the application, and run nullify selfhosted maintenance off --apply. Nothing changed",
		ErrInvalidOption, k.release, name(k.release, "pg"))
}

// render makes the manifest of the restored cluster with the chart.
func (p *pointInTimePlan) render(ctx context.Context, k *kube, chart chartSource) error {
	target := p.archive.Target
	if target == latestPoint {
		target = ""
	}
	args := append([]string{"upgrade", k.release, chart.ref}, chart.versionArgs()...)
	args = append(args, "--reset-then-reuse-values", "--set-string", archiveServerValue+"="+p.archive.Server)
	for _, value := range []string{"sourceDestinationPath=" + p.values.postgresArchive(), "sourceServerName=" + p.archive.Source, "targetTime=" + target, "endpointURL=", "credentials=", "credentialsSecret=", "endpointCA.name="} {
		args = append(args, "--set-string", "postgresql.cloudnativepg.recovery."+value)
	}
	plan, err := dryRun(ctx, k, args...)
	if err != nil {
		return err
	}

	var manifest bytes.Buffer
	for _, object := range []struct{ kind, name string }{{"ObjectStore", p.cluster + "-source"}, {"Cluster", p.cluster}, {"ScheduledBackup", p.cluster}} {
		document, err := plan.document(object.kind, object.name)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(&manifest, "---\n%s", document)
	}
	p.manifest = manifest.Bytes()
	return nil
}

// describe says what the restore replaces.
func (p *pointInTimePlan) describe(k *kube) string {
	state := "the end of its archive"
	if p.archive.Target != latestPoint {
		state = p.archive.Target + ". Everything that they stored after that time is lost"
	}
	return fmt.Sprintf("Restore takes the databases %s of release %s in namespace %s back to %s. It stops the workloads, deletes the PostgreSQL cluster %s and its volumes, and makes the cluster again from the archive %s in %s. "+
		"The key Secrets and the files of the object store stay as they are now.",
		strings.Join(p.values.facts.Databases, ", "), k.release, k.namespace, state, p.cluster, p.archive.Source, p.values.postgresArchive())
}

// warning names what the restore cannot keep, or "".
func (p *pointInTimePlan) warning() string {
	if !p.dead || p.archive.LicenseState != "" {
		return ""
	}
	return fmt.Sprintf("WARNING: no instance of the PostgreSQL cluster %s runs, so the last transactions can be missing from the archive, and the licence state, the counted use and the revoked API tokens go back to the restored time too", p.cluster)
}

// restorePointInTime takes the databases of an installed release back to a time
// of their archive. It is a restore whose data come from the archive: it has the
// same confirmation, lock, journal and repeat rules.
func restorePointInTime(ctx context.Context, k *kube, in io.Reader, o restoreOptions) error {
	keepData, prior, err := planRepeat(ctx, k, o)
	if err != nil {
		return err
	}
	if err := refuseGitOpsRecovery(ctx, k, recoverRestore, o.syncOff); err != nil {
		return err
	}
	p, err := planPointInTime(ctx, k, o, prior, time.Now())
	if err != nil {
		return err
	}
	question := p.describe(k)
	warning := p.warning()
	switch {
	case keepData:
		question = fmt.Sprintf("An earlier run of this restore restored the databases at %s. This run keeps them, stops release %s in namespace %s, upgrades it and starts it again.",
			prior.step(stepRestore).At.Format(time.RFC3339), k.release, k.namespace)
		p.archive.Server = prior.Archive.Server
	case warning != "":
		_, _ = fmt.Fprintln(k.stderr, warning)
	}
	if err := p.checkLicenseState(); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(k.stderr, databaseTarget(k, p.values))
	if err := confirmRestore(ctx, k, in, o, question); err != nil {
		return err
	}
	if prior.unfinished() && !prior.continues(operationRestore) {
		return refuseUnfinished(ctx, k)
	}
	if err := freeStaleRevision(ctx, k, prior, o.timeout, time.Now()); err != nil {
		return err
	}
	if !keepData {
		if err := p.render(ctx, k, o.chart); err != nil {
			return err
		}
	}

	o.archive, o.reopenImport = &p.archive, true
	o.upgradeArgs = []string{"--set-string", archiveServerValue + "=" + p.archive.Server}
	if p.dead {
		for _, database := range p.values.facts.Databases {
			o.missing = append(o.missing, missingDatabase{name: database})
		}
	}
	holder, j, err := startRestore(ctx, k, o, keepData)
	if err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operationRestore)
	defer sig.stop()
	err = runHeld(sig, k, holder, operationRestore, func(ctx context.Context) error {
		operation := maintenanceOperation{k: k, journal: j, cleanup: sig.cleanup, now: time.Now}
		step := func(name string, run func() error) error {
			return operation.step(ctx, name, false, func(context.Context) error { return run() })
		}
		if err := replaceData(ctx, k, p.values, o, func(ctx context.Context) error { return p.load(ctx, k, j, o.timeout) }, step); err != nil {
			return err
		}
		if err := status(ctx, k); err != nil {
			return err
		}
		warnLostWorkerBuilds(ctx, k, p.values)
		p.printSteps(k, warning != "")
		return nil
	})
	return finishRestore(sig.cleanup, k, j, err)
}

// printSteps prints what the restore leaves to the operator. tokensBack says that
// revoked API tokens went back to the restored time.
func (p *pointInTimePlan) printSteps(k *kube, tokensBack bool) {
	_, _ = fmt.Fprintf(k.stdout, "\nNext steps:\n"+
		"  1. Set %s to %s in your values files or Git repository: the restored database archives to this folder, and it cannot write to the earlier one.\n"+
		"  2. Check that nullify selfhosted health shows a completed base backup. Until then, no restore to a later time is possible.\n"+
		"  3. The files of the object store were not taken back: a report of the restored time can name a file that was deleted since.\n", archiveServerValue, p.archive.Server)
	if tokensBack {
		_, _ = fmt.Fprintf(k.stdout, "  4. %s\n", revokedTokensStep)
	}
}

// load replaces the PostgreSQL cluster with one from the archive. The workloads
// are stopped. A repeat makes the cluster again from the same archive.
func (p *pointInTimePlan) load(ctx context.Context, k *kube, j *journal, timeout string) error {
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return fmt.Errorf("%w: timeout %q: %w", ErrInvalidOption, timeout, err)
	}
	if !p.dead && (p.archive.LicenseState == "" || !p.replaced) {
		if err := p.keepLatest(ctx, k); err != nil {
			return err
		}
	}
	j.LoadStarted = true
	if err := j.save(ctx, k, time.Now()); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deleting the PostgreSQL cluster %s and its volumes; its archive %s stays\n", p.cluster, p.archive.Source)
	for _, args := range [][]string{
		{"delete", cnpgScheduledBackups, p.cluster},
		{"delete", cnpgClusters, p.cluster},
		{"delete", "persistentvolumeclaims", "--selector", "cnpg.io/cluster=" + p.cluster},
	} {
		if _, err := k.kubectlIn(ctx, append(args, "--ignore-not-found", "--wait=true", "--timeout="+timeout)...); err != nil {
			return fmt.Errorf("delete the PostgreSQL cluster %s: %w", p.cluster, err)
		}
	}
	if err := k.apply(ctx, p.manifest); err != nil {
		return fmt.Errorf("make the PostgreSQL cluster %s from its archive: %w", p.cluster, err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: restoring the PostgreSQL cluster %s from its archive; this can take hours for a large database\n", p.cluster)
	if err := waitCNPGCluster(ctx, k, p.cluster, limit); err != nil {
		return err
	}
	return p.mergeLicenseState(ctx, k, j)
}

// waitCNPGCluster waits until every instance of the cluster is ready.
func waitCNPGCluster(ctx context.Context, k *kube, cluster string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		var c cnpgCluster
		if err := k.getJSON(ctx, &c, cnpgClusters, cluster); err != nil {
			return fmt.Errorf("read the PostgreSQL cluster %s: %w", cluster, err)
		}
		if c.Status.Phase == cnpgHealthyPhase && c.Status.ReadyInstances >= c.Spec.Instances {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: the PostgreSQL cluster %s is not ready after %s: phase %q, %d of %d instances. A Pod of its recovery Job shows the cause: %s. For a large database, give a longer --timeout",
				ErrTimeout, cluster, limit, c.Status.Phase, c.Status.ReadyInstances, c.Spec.Instances, k.kubectlHint("logs --selector cnpg.io/cluster="+cluster+" --all-containers --tail=50"))
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// closeWALSQL commits a transaction, so that the archive has a time after every
// restore target, and prints the log file that holds it.
const closeWALSQL = `SELECT pg_logical_emit_message(true, 'nullify', 'restore') IS NOT NULL AS marked \gset
SELECT pg_walfile_name(pg_switch_wal());
`

// archivedWALSQL tells whether the archive has the log file %s.
const archivedWALSQL = `SELECT coalesce(left(last_archived_wal, 24) COLLATE "C" >= %s, false) FROM pg_stat_archiver;
`

// keepLatest saves what the restore must not take back, and waits until the
// archive holds every transaction: after that, the cluster can go. The archive of
// a cluster that an earlier run restored is not the one that the restore reads.
func (p *pointInTimePlan) keepLatest(ctx context.Context, k *kube) error {
	box, err := startToolbox(ctx, k, p.values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	if p.archive.LicenseState == "" {
		if err := p.saveLicenseState(ctx, k, box); err != nil {
			return err
		}
	}
	if p.replaced {
		return nil
	}
	database := p.values.Advanced.PostgreSQL.Databases.App
	server := databaseServer{databases: []string{database}}
	file, err := box.serverQuery(ctx, p.values, server, database, closeWALSQL)
	if err != nil {
		return fmt.Errorf("close the log of PostgreSQL: %w. The database is not changed", err)
	}
	for deadline := time.Now().Add(walArchiveLimit); ; {
		archived, err := box.serverQuery(ctx, p.values, server, database, fmt.Sprintf(archivedWALSQL, quoteLiteral(file)))
		if err != nil {
			return fmt.Errorf("read the state of the archive: %w. The database is not changed", err)
		}
		if archived == "t" {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: the archive did not get the log file %s in %s, so the restore would lose the last transactions. nullify selfhosted health shows the cause. The database is not changed", ErrTimeout, file, walArchiveLimit)
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// licenseStateEnd is the last line of a complete file of saveLicenseState.
const licenseStateEnd = "-- nullify: complete"

// dumpKeptSQL prints the temporary tables of keep-license-state.sql as SQL that
// makes them again in the transaction of merge-license-state.sql.
const dumpKeptSQL = `
SELECT format('SELECT %L', format(E'CREATE TEMP TABLE %I (%s) ON COMMIT DROP;\nCOPY pg_temp.%I FROM stdin;', c.relname, a.columns, c.relname)),
  format('COPY pg_temp.%I TO STDOUT', c.relname), $$SELECT '\.'$$
FROM pg_class c, LATERAL (SELECT string_agg(format('%I %s', attname, format_type(atttypid, atttypmod)), ', ' ORDER BY attnum) AS columns
  FROM pg_attribute WHERE attrelid = c.oid AND attnum > 0 AND NOT attisdropped) a
WHERE c.relnamespace = pg_my_temp_schema() AND c.relkind = 'r' AND c.relname LIKE 'kept\_%' ORDER BY c.relname \gexec
SELECT '` + licenseStateEnd + `';
ROLLBACK;
`

// saveLicenseState writes what the restore must not take back to a private file of
// this machine: the restore replaces the whole server, so no transaction can hold
// it.
func (p *pointInTimePlan) saveLicenseState(ctx context.Context, k *kube, box *toolbox) error {
	id, err := clusterID(ctx, k)
	if err != nil {
		return err
	}
	dir, err := installDir(k, id)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	var state bytes.Buffer
	app := p.values.Advanced.PostgreSQL.Databases.App
	sql := "BEGIN;\n" + p.values.facts.LicenseStateSQL.Keep + "\n" + dumpKeptSQL
	if err := box.psql(ctx, strings.NewReader(sql), &state, append([]string{"-XAtq", "-v", "ON_ERROR_STOP=1"}, databaseArgs(p.values, app)...)...); err != nil {
		return fmt.Errorf("save the licence state of database %s: %w. The database is not changed", app, err)
	}
	if !strings.HasSuffix(strings.TrimSpace(state.String()), licenseStateEnd) {
		return fmt.Errorf("%w: the licence state of database %s was not read completely. The database is not changed", ErrCommand, app)
	}
	path := filepath.Join(dir, "license-state-"+p.archive.Server+".sql")
	if err := writePrivate(path, state.Bytes()); err != nil {
		return err
	}
	p.archive.LicenseState = path
	return nil
}

// checkLicenseState fails when an earlier run saved the licence state on another
// machine, and nothing else has it.
func (p *pointInTimePlan) checkLicenseState() error {
	if p.archive.LicenseState == "" {
		return nil
	}
	_, err := os.Stat(p.archive.LicenseState)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: the earlier run of this restore saved the licence state in %s, which this machine does not have. Run the restore on the machine of that run, or copy the file to this path", ErrInvalidOption, p.archive.LicenseState)
	}
	if err != nil {
		return fmt.Errorf("read the saved licence state: %w", err)
	}
	return nil
}

// mergeLicenseState writes the saved licence state into the restored database.
func (p *pointInTimePlan) mergeLicenseState(ctx context.Context, k *kube, j *journal) error {
	path := p.archive.LicenseState
	if path == "" {
		return nil
	}
	state, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read the saved licence state: %w", err)
	}
	box, err := startToolbox(ctx, k, p.values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	app := p.values.Advanced.PostgreSQL.Databases.App
	if err := box.waitDatabase(ctx, p.values, app); err != nil {
		return err
	}
	sql := io.MultiReader(bytes.NewReader(state), strings.NewReader("\n"+p.values.facts.LicenseStateSQL.Merge+"\n"))
	if err := box.psql(ctx, sql, io.Discard, append([]string{"-Xq", "-v", "ON_ERROR_STOP=1", "--single-transaction", "--file=-"}, databaseArgs(p.values, app)...)...); err != nil {
		return fmt.Errorf("write the licence state into the restored database %s: %w", app, err)
	}
	p.archive.LicenseState = ""
	if err := j.save(ctx, k, time.Now()); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the restore no longer needs %s: delete it (%v)\n", path, err)
	}
	return nil
}

// previewPointInTime prints what restore --point-in-time --apply would do. It
// changes nothing.
func previewPointInTime(cmd *cobra.Command, k *kube, o restoreOptions) error {
	ctx := cmd.Context()
	keepData, prior, err := planRepeat(ctx, k, o)
	if err != nil {
		return err
	}
	p, err := planPointInTime(ctx, k, o, prior, time.Now())
	if err != nil {
		return err
	}
	confirmation, err := k.confirmation(ctx)
	if err != nil {
		return err
	}
	preview := restorePreview{Context: k.context, ConfirmRelease: confirmation, Release: k.release, Namespace: k.namespace, PointInTime: p.archive.Target, EarliestPoint: &p.archive.First,
		KeepsDatabases: keepData, Target: databaseTarget(k, p.values)}
	text := "dry run: " + p.describe(k) + "\nThe archive goes back to " + p.archive.First.UTC().Format(time.RFC3339)
	if !p.newest.IsZero() {
		preview.NewestBaseBackup = &p.newest
		text += ", and its newest base backup is from " + p.newest.UTC().Format(time.RFC3339)
	}
	if keepData {
		text = fmt.Sprintf("dry run: would keep the databases of release %s in namespace %s, because an earlier run of this restore restored them at %s, and finish the other steps",
			k.release, k.namespace, prior.step(stepRestore).At.Format(time.RFC3339))
	} else {
		if err := p.render(ctx, k, o.chart); err != nil {
			return err
		}
		preview.Warning = p.warning()
	}
	text += "\n" + preview.Target + "\n"
	if preview.Warning != "" {
		text += preview.Warning + "\n"
	}
	return emit(cmd, preview, func(w io.Writer) error {
		if _, err := io.WriteString(w, text); err != nil {
			return err
		}
		return k.printConfirmation(ctx, w)
	})
}
