package operator

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

type restoreOptions struct {
	from       string
	secretsKey string
	stamp      string
	// pointInTime is the target of --point-in-time: an RFC 3339 time in UTC or
	// latestPoint.
	pointInTime string
	// archive records a restore to pointInTime in the journal.
	archive *archiveRestore
	// newArchive is the folder in which a PostgreSQL cluster that this run makes
	// starts its archive.
	newArchive string
	// upgradeArgs are helm values of the upgrade that follows the restore.
	upgradeArgs []string
	chart       chartSource
	timeout     string
	force       bool
	// restoreAgain restores the databases although an earlier run did.
	restoreAgain bool
	yes          bool
	secretsOnly  bool
	// onlyMissing is --only-missing: with secretsOnly, add what the cluster
	// lacks and keep every value that it has.
	onlyMissing bool
	// values are the values files that a rehearsal puts over the values of
	// the backup.
	values []string
	// savedValues is the file with the values of the backup. It is empty when
	// the backup holds none.
	savedValues string
	// freshRings is true when no process of the release has key rings that the
	// backup could take back.
	freshRings bool
	// syncOff is the word of the operator that no GitOps tool syncs the release.
	syncOff bool
	// rendered is true for a release that helm does not know: the restore ends in
	// a maintenance window, and a sync from Git starts the release.
	rendered bool
	// license is the licence file of --license.
	license string
	// rehearsal demands databases and buckets that the installation of the
	// backup does not use.
	rehearsal bool
	// replaceInstallation names another installation whose data the operator
	// wants to replace.
	replaceInstallation string
	// confirmRelease is --confirm-release.
	confirmRelease string
	// missing are the databases that the restore makes, because they do not
	// exist.
	missing []missingDatabase
	// reopenImport is true when the restore can leave the vulnerability
	// database of an installed release without the data that it had.
	reopenImport bool
	// repeatFlags are the flags that a repeat of the restore needs again, and
	// installedFlags those that it needs when the release exists, which takes
	// no values files.
	repeatFlags, installedFlags string
	// refreshPullSecrets writes a fresh registry login to the image pull
	// Secrets of the release, whose saved copy has expired.
	refreshPullSecrets func(context.Context, *kube, *chartValues) error
}

type savedSecret struct {
	APIVersion string `json:"apiVersion" yaml:"apiVersion"`
	Kind       string `json:"kind" yaml:"kind"`
	Metadata   struct {
		Name        string            `json:"name" yaml:"name"`
		Labels      map[string]string `json:"labels,omitempty" yaml:"labels,omitempty"`
		Annotations map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	} `json:"metadata" yaml:"metadata"`
	Type string            `json:"type,omitempty" yaml:"type,omitempty"`
	Data map[string]string `json:"data" yaml:"data"`
}

// restore brings a release back from a backup directory or from an in-cluster
// backup: for a directory, the Secrets first, so the chart reuses the saved
// keys, and the release when it is absent, after secrets init makes the
// Secrets that the backup does not hold. Then both take the same path:
// everything that writes to the databases stops, the data is replaced, and an
// upgrade whose migrations run again brings the schema forward and starts the
// workloads.
func restore(ctx context.Context, k *kube, in io.Reader, o restoreOptions) error {
	var manifest backupManifest
	var secrets []savedSecret
	question := fmt.Sprintf("Restore replaces the databases of release %s in namespace %s with backup %s. Restore the key Secrets first.", k.release, k.namespace, o.stamp)
	if o.stamp == "" {
		var err error
		if manifest, err = checkBackupFiles(k, o); err != nil {
			return err
		}
		if secrets, _, err = openRestoreSecrets(ctx, k, o); err != nil {
			return err
		}
		if !o.secretsOnly {
			removeValues, err := o.readSavedValues(secrets)
			defer removeValues()
			if err != nil {
				return err
			}
		}
		if secrets, err = keepNewerSecrets(ctx, k, secrets); err != nil {
			return err
		}
		if o.secretsOnly {
			question = fmt.Sprintf("Restore the key Secrets of release %s in namespace %s from revision %d. When replacing keys, the backup must match the data the release uses.",
				k.release, k.namespace, manifest.Revision)
		} else {
			question = fmt.Sprintf("Restore replaces the databases %s of release %s in namespace %s with the backup of %s (revision %d). Restore the object store buckets of buckets.json first.",
				strings.Join(manifest.Databases, ", "), k.release, k.namespace, manifest.CreatedAt.Format("2006-01-02 15:04 MST"), manifest.Revision)
		}
	}
	keepData, prior, err := planRepeat(ctx, k, o)
	if err != nil {
		return err
	}
	earlier, err := readRestoreJob(ctx, k, o.earlierJob(prior))
	if err != nil {
		return err
	}
	if earlier != nil && !keepData {
		question = fmt.Sprintf("Job %s of an earlier run of this restore replaces the databases of release %s in namespace %s with backup %s. This run waits for it, upgrades the release and starts it.",
			earlier.Metadata.Name, k.release, k.namespace, o.stamp)
	}
	if keepData {
		question = fmt.Sprintf("An earlier run of this restore restored the databases at %s. This run keeps them, stops release %s in namespace %s, upgrades it and starts it again.",
			prior.step(stepRestore).At.Format(time.RFC3339), k.release, k.namespace)
	}
	if o.secretsOnly {
		if err := confirmRestore(ctx, k, in, o, question); err != nil {
			return err
		}
		if _, err := checkNoActiveRun(ctx, k, time.Now()); err != nil {
			return err
		}
		return restoreKeySecrets(ctx, k, in, manifest, secrets, o)
	}

	if err := refuseGitOpsRecovery(ctx, k, recoverRestore, o.syncOff); err != nil {
		return err
	}
	record, err := restoreRecord(ctx, k)
	if err != nil {
		return err
	}
	installed := record != recordNone
	o.rendered = record == recordFacts
	if installed && len(o.values) > 0 {
		return o.errInstalledValues(k)
	}
	if record != recordHelm && o.stamp != "" {
		return stampNeedsHelm(ctx, k, o.stamp)
	}
	if !installed {
		if err := o.checkSavedValues(k); err != nil {
			return err
		}
	}
	if !o.rendered {
		if o.chart, err = restoreChart(ctx, k, o.chart, manifest.ChartVersion, installed); err != nil {
			return err
		}
	}
	installArgs := restoreInstallArgs(k, o, o.values)
	values, err := restoreTarget(ctx, k, installed, installArgs)
	if err != nil {
		return err
	}
	if !installed && values.postgresArchive() != "" {
		o.newArchive = archiveServer(k.release, time.Now())
		installArgs = append(installArgs, values.newArchiveArgs(o.newArchive)...)
	}
	if o.rehearsal {
		if err := planRehearsal(ctx, k, o, values, secrets); err != nil {
			return err
		}
	}
	if !installed {
		if err := refuseMissing(ctx, k, o, values, secrets); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintln(k.stderr, databaseTarget(k, values))
	o.freshRings = !installed || values.Advanced.Maintenance.Mode == maintenanceStopped
	if !installed && !o.rehearsal {
		if warning := sharedBackupWarning(k, values, o.newArchive); warning != "" {
			_, _ = fmt.Fprintln(k.stderr, warning)
		}
	}
	if installed && o.stamp == "" && !keepData && !values.facts.ReadonlyPostgres.TokenAuth {
		checkCtx, stop := interruptible(ctx)
		o.missing, err = missingDatabases(checkCtx, k, values, o.from)
		stop()
		if err != nil {
			return err
		}
		if len(o.missing) > 0 {
			question += fmt.Sprintf(" These databases do not exist, and the restore makes them: %s.", databaseNames(o.missing))
		}
	}
	if err := confirmRestore(ctx, k, in, o, question); err != nil {
		return err
	}
	if prior.unfinished() && !prior.continues(operationRestore) {
		return refuseUnfinished(ctx, k)
	}
	if installed {
		if err := checkRestorable(values, o, manifest.Databases); err != nil {
			return err
		}
	}
	if record == recordHelm {
		if err := freeStaleRevision(ctx, k, prior, o.timeout, time.Now()); err != nil {
			return err
		}
	}
	existing := values.withoutDatabases(o.missing)
	present, load, err := planRestore(ctx, k, values, o, manifest.Databases, secrets)
	if err != nil {
		return err
	}
	var loaded []string
	if installed && o.stamp == "" && !keepData {
		loaded = manifest.Databases
	}
	checkCtx, stopCheck := interruptible(ctx)
	err = checkRestoreDatabases(checkCtx, k, existing, o, installed, installArgs, secrets, loaded)
	if err == nil && installed && o.stamp == "" && !keepData && slices.Contains(existing.facts.Databases, values.Advanced.PostgreSQL.Databases.App) {
		err = checkBackupTracksLicense(checkCtx, k, values, o.from, manifest.Databases)
	}
	stopCheck()
	if err != nil {
		return err
	}
	if installed && !values.temporalBundled() && earlier == nil {
		checkCtx, stop := interruptible(ctx)
		err := checkTemporalStopped(checkCtx, k, existing)
		stop()
		if err != nil {
			return err
		}
	}

	if o.stamp != "" && !keepData && earlier == nil {
		if manifest, err = checkStamp(ctx, k, o.chart, o.stamp, o.timeout); err != nil {
			return err
		}
	}
	o.reopenImport = installed && (keepData || earlier != nil || o.replacesVulnData(values, manifest.Databases))

	holder, j, err := startRestore(ctx, k, o, keepData)
	if err != nil {
		return err
	}
	sig := catchSignals(ctx, k.stderr, operationRestore)
	defer sig.stop()
	cleanup := sig.cleanup
	err = runHeld(sig, k, holder, operationRestore, func(ctx context.Context) error {
		operation := maintenanceOperation{k: k, journal: j, cleanup: cleanup, now: time.Now}
		step := func(name string, run func() error) error {
			return operation.step(ctx, name, false, func(context.Context) error { return run() })
		}
		return restoreData(ctx, k, o, j, installed, installArgs, values, secrets, present, load, step)
	})
	if err == nil && o.rendered {
		return holdForSync(cleanup, k, j, manifest)
	}
	return finishRestore(cleanup, k, j, err)
}

// replacesVulnData reports whether a restore of databases replaces the
// vulnerability database or makes it because it does not exist.
func (o restoreOptions) replacesVulnData(values *chartValues, databases []string) bool {
	name := values.Advanced.PostgreSQL.Databases.VulnDatabase
	return slices.Contains(databases, name) || slices.ContainsFunc(o.missing, func(d missingDatabase) bool { return d.name == name })
}

// holdForSync leaves a restored release that helm does not know in a maintenance
// window: only a sync from Git can run its migrations and start it.
func holdForSync(ctx context.Context, k *kube, j *journal, manifest backupManifest) error {
	j.Operation, j.State = operationMaintenance, journalHeld
	if err := j.save(ctx, k, time.Now()); err != nil {
		return lockKept{fmt.Errorf("%w. The databases are restored and the workloads of release %s are stopped: %s starts them after the sync", err, k.release, startAndUnlock)}
	}
	return &outcomeError{code: ExitNeedsAction, err: fmt.Errorf("the data of release %s is restored and its workloads are stopped. Now set the chart version %s and the values of the backup in the Git repository, "+
		"sync the application, which runs the migrations, and then run nullify selfhosted maintenance off --apply. Turn the automatic sync on again after that", k.release, firstNonEmpty(manifest.ChartVersion, "of the backup"))}
}

// planRepeat reports whether this restore continues an earlier run that
// already restored the databases, and returns the journal of that run.
func planRepeat(ctx context.Context, k *kube, o restoreOptions) (bool, *journal, error) {
	if o.secretsOnly {
		return false, nil, nil
	}
	prior, err := readJournal(ctx, k)
	if err != nil {
		return false, nil, err
	}
	backup, err := o.backup()
	if err != nil {
		return false, nil, err
	}
	keep, err := keepsRestoredData(prior, operationRestore, backup, o.restoreAgain)
	return keep, prior, err
}

// backup returns the identity of the backup that the restore reads. A backup
// of a CLI before checksums has no checksum.
func (o restoreOptions) backup() (backupIdentity, error) {
	if o.pointInTime != "" {
		return backupIdentity{stamp: "point in time " + o.pointInTime}, nil
	}
	if o.stamp != "" {
		return backupIdentity{stamp: o.stamp}, nil
	}
	dir, err := filepath.Abs(o.from)
	if err != nil {
		return backupIdentity{}, fmt.Errorf("find the backup folder: %w", err)
	}
	sum, err := fileSHA256(filepath.Join(dir, checksumsFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return backupIdentity{}, fmt.Errorf("read %s: %w", checksumsFile, err)
	}
	return backupIdentity{dir: dir, sha256: sum}, nil
}

// startRestore takes the maintenance Lease for a restore and writes its
// journal. It refuses an unfinished operation other than a restore that
// failed, which a restore runs again. A restore from a directory makes the
// namespace first, which holds the Lease. With keepData, the journal takes over
// the finished restore of the databases.
func startRestore(ctx context.Context, k *kube, o restoreOptions, keepData bool) (string, *journal, error) {
	prior, err := readJournal(ctx, k)
	if err != nil {
		return "", nil, err
	}
	if prior.unfinished() && !prior.continues(operationRestore) {
		return "", nil, refuseUnfinished(ctx, k)
	}
	backup, err := o.backup()
	if err != nil {
		return "", nil, err
	}
	if o.stamp == "" {
		if err := ensureNamespace(ctx, k); err != nil {
			return "", nil, err
		}
	}
	holder := newHolder()
	j := &journal{Operation: operationRestore, Holder: holder, BackupDir: firstNonEmpty(backup.dir, backup.stamp), BackupSHA256: backup.sha256, Archive: o.archive, Chart: o.chart.ref, RepeatFlags: o.repeatFlags,
		State: journalRunning, StartedAt: time.Now().UTC()}
	if keepData {
		j.Steps = []journalStep{prior.step(stepRestore)}
	}
	if prior.unfinished() {
		j.SavedSecrets, j.LoadStarted, j.RestoreJob = prior.SavedSecrets, prior.LoadStarted, o.earlierJob(prior)
	}
	if err := beginOperation(ctx, k, j, prior, prior.endedHolder()); err != nil {
		return "", nil, err
	}
	return holder, j, nil
}

// finishRestore closes the journal of a restore. A restore that failed keeps
// the Lease, so only a new restore or maintenance off --force continues.
func finishRestore(ctx context.Context, k *kube, j *journal, err error) error {
	switch {
	case errors.Is(err, ErrLeaseLost):
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	case err != nil:
		j.endedWith(err)
		if putBackErr := putBackSecrets(ctx, k, j); putBackErr != nil {
			err = errors.Join(err, putBackErr)
		}
		return j.fail(ctx, k, time.Now(), err, "the release keeps the maintenance lock, and workloads can be stopped",
			"fix the cause and run "+j.continueCommand()+" ("+repeatAsks+")"+j.repeatNote(), j.giveUpHint())
	}
	return j.complete(ctx, k, time.Now())
}

// restoreData restores the Secrets, installs an absent release and replaces
// the data.
func restoreData(ctx context.Context, k *kube, o restoreOptions, j *journal, installed bool, installArgs []string, values *chartValues, secrets []savedSecret, present map[string]bool, load loadFunc, step stepRunner) error {
	loaded, err := waitRestoreJob(ctx, k, j.RestoreJob)
	if err != nil {
		return err
	}
	if loaded {
		load = func(context.Context, *journal) error { return nil }
	}

	if o.stamp == "" {
		if err := step(stepSecrets, func() error {
			return restoreSecrets(ctx, k, secrets, present, func(secret, saved string) error { return j.recordSavedSecret(ctx, k, secret, saved) })
		}); err != nil {
			return err
		}
		if values.Advanced.Images.PullCredentials.Enabled && o.refreshPullSecrets != nil {
			planned := *k
			planned.licenseSecret = values.License.ExistingSecret
			if err := o.refreshPullSecrets(ctx, &planned, values); err != nil {
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: refresh the image pull Secrets: %v. If Pods show ImagePullBackOff, run nullify selfhosted registry pull-secret refresh --apply\n", err)
			}
		}
	}
	if installed {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: release %s is installed; it keeps its current values, not those of the backup\n", k.release)
		if o.stamp == "" {
			loadData := load
			load = func(ctx context.Context, j *journal) error {
				if err := loadData(ctx, j); err != nil {
					return err
				}
				err := restoreObjectStoreUsers(ctx, k, values, o.force && present[values.facts.Blob.Secret], o.timeout)
				if errors.Is(err, errNoHelmRecord) {
					_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: the sync from Git must run the bucket Job again: it gives the object store users their keys")
					return nil
				}
				return err
			}
		}
	} else {
		if err := step(stepInstall, func() error {
			err := installForRestore(ctx, k, o, installArgs, values)
			if o.repeatFlags == o.installedFlags {
				return err
			}
			if made, readErr := k.releaseInstalled(context.WithoutCancel(ctx)); readErr == nil && made {
				j.RepeatFlags = o.installedFlags
			}
			return err
		}); err != nil {
			return err
		}
	}

	replace := func(ctx context.Context) error {
		j.LoadStarted = true
		if err := j.save(ctx, k, time.Now()); err != nil {
			return err
		}
		if err := createDatabases(ctx, k, values, o.missing); err != nil {
			return err
		}
		return load(ctx, j)
	}
	if err := replaceData(ctx, k, values, o, replace, step); err != nil {
		return err
	}
	warnMissingLicense(ctx, k, values)
	if o.rendered {
		return nil
	}
	if err := status(ctx, k); err != nil {
		return err
	}
	if !o.rehearsal {
		warnLostWorkerBuilds(ctx, k, values)
	}
	files := &report{out: k.stdout, table: true}
	checkBlobStore(ctx, k, values, files, blobSample)
	files.flush()
	printRestoreSteps(ctx, k, o, !installed || len(o.missing) > 0)
	return nil
}

// revokedTokensStep is for databases that replace no earlier ones, so that
// nothing shows which credentials ended since the backup.
const revokedTokensStep = "API tokens that were revoked after the backup can work again: check Settings, API tokens."

// printRestoreSteps prints what a restore leaves to the operator: the DNS
// names, because a new install has a new load balancer, and the files of the
// object store, which a backup directory does not hold. newDatabases says that no
// database had the credentials that were revoked after the backup.
func printRestoreSteps(ctx context.Context, k *kube, o restoreOptions, newDatabases bool) {
	var steps []string
	if !o.rehearsal {
		addresses := ingressAddresses(ctx, k)
		hosts := slices.DeleteFunc(sortedKeys(addresses), func(host string) bool { return host == "" })
		steps = dnsSteps(addresses, hosts, "if they point at another address")
		waiting := slices.DeleteFunc(hosts, func(host string) bool { return addresses.of(host) != "" })
		if len(waiting) > 0 {
			steps = append(steps, fmt.Sprintf("Point the DNS names %s at their load balancer when it has an address: kubectl --namespace %s get ingress shows it.", strings.Join(waiting, ", "), k.namespace))
		}
		if len(steps) == 0 {
			steps = append(steps, "Check that the DNS names of the release point at the load balancer of this cluster.")
		}
	}
	if o.from != "" {
		var saved backupBuckets
		raw, err := os.ReadFile(filepath.Join(o.from, bucketsFile))
		if err == nil {
			err = json.Unmarshal(raw, &saved)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the names of the buckets are not known, because %s of the backup cannot be read: %v\n", bucketsFile, err)
		}
		buckets := slices.Compact(slices.Sorted(maps.Values(saved.Buckets)))
		what := "The files of the object store were not restored"
		if len(buckets) > 0 {
			what = fmt.Sprintf("The files of %d buckets were not restored (%s)", len(buckets), strings.Join(buckets, ", "))
		}
		steps = append(steps, what+", because the backup does not hold them. If the object store of this release is new or empty, copy them there from your copy of the buckets with the tools of the object store.")
	}
	if o.newArchive != "" {
		steps = append(steps, fmt.Sprintf("Set %s to %s in your values files: the PostgreSQL cluster archives to this folder, and it cannot write to the folder of the earlier cluster.", archiveServerValue, o.newArchive))
	}
	if newDatabases && !o.rehearsal {
		steps = append(steps, revokedTokensStep)
	}

	_, _ = fmt.Fprintln(k.stdout, "\nNext steps:")
	for i, step := range steps {
		_, _ = fmt.Fprintf(k.stdout, "  %d. %s\n", i+1, step)
	}
}

// installForRestore installs the release of the backup with its saved values,
// after it makes the Secrets that the backup does not hold.
func installForRestore(ctx context.Context, k *kube, o restoreOptions, installArgs []string, values *chartValues) error {
	if err := initSecrets(ctx, k, values); err != nil {
		return fmt.Errorf("make the Secrets of release %s that the backup does not hold: %w", k.release, err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: installing release %s with the saved values\n", k.release)
	stopCopies := followPullSecretCopies(ctx, k, values)
	if err := errors.Join(k.helmWait(ctx, o.timeout, installArgs...), stopCopies()); err != nil {
		return fmt.Errorf("install release %s: %w", k.release, err)
	}
	if values.temporalBundled() {
		return nil
	}
	return checkTemporalStopped(ctx, k, values)
}

func restoreKeySecrets(ctx context.Context, k *kube, in io.Reader, manifest backupManifest, secrets []savedSecret, o restoreOptions) error {
	if o.onlyMissing {
		return addMissingSecrets(ctx, k, in, manifest, secrets, o)
	}
	exists, err := namespaceExists(ctx, k, k.namespace)
	if err != nil {
		return err
	}
	if !exists {
		if err := ensureNamespace(ctx, k); err != nil {
			return err
		}
	}
	present, err := presentSecrets(ctx, k, secrets, o.force)
	if err != nil {
		return err
	}
	if err := restoreSecrets(ctx, k, secrets, present, nil); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "%d key Secrets of release %s restored in namespace %s; continue with the provider restore and install the licence separately if needed\n", len(secrets), k.release, k.namespace)
	return nil
}

// missingSecrets is what restore --only-missing adds to the cluster.
type missingSecrets struct {
	absent []savedSecret
	added  map[string]map[string]string
	// unproved tells why nothing shows that the backup is of this install. It is
	// empty when the install id or an encryption key is the same.
	unproved string
}

// otherInstallSteps tells how to continue when a backup has another identity
// than the cluster. The operator can know that both are one install.
const otherInstallSteps = "Use a backup of this installation. If the databases hold the data of this backup and only the install id changed, for example with a new licence request, " +
	"run the command without --only-missing. --secrets-only alone adds the Secrets that the cluster lacks and overwrites nothing: it stops when a Secret of the cluster differs from the backup. " +
	"--secrets-only --force with the --confirm-release value of its preview overwrites each Secret that differs with the one of the backup, install id and keys included, and keeps the old one as <name>" + savedSecretSuffix

// planMissingSecrets compares the saved Secrets with those of the cluster and
// changes nothing. It refuses a backup with another install id or another
// encryption key: the keys of another installation cannot read the stored data.
// The install id of the installed licence stands in for the one of the cluster
// when the cluster lost it with its keys. In the Secret of an integration, an
// empty key belongs to another app and unused keys were used, so both stay.
func planMissingSecrets(ctx context.Context, k *kube, manifest backupManifest, secrets []savedSecret) (missingSecrets, error) {
	plan := missingSecrets{added: map[string]map[string]string{}}
	var other []string
	var backupID string
	proved := false
	for _, secret := range secrets {
		current, found, err := readPresentSecret(ctx, k, secret.Metadata.Name)
		if err != nil {
			return plan, err
		}
		if !found {
			plan.absent = append(plan.absent, secret)
		}
		for key, value := range secret.Data {
			if key == "install-id" {
				backupID = value
			}
			identity := key == "install-id" || slices.Contains(encryptionKeys, key)
			kept, present := current.Data[key]
			switch {
			case !found || value == "":
			case current.Data[integrationKey] != "" && (present || strings.HasPrefix(key, unusedKeyPrefix)):
			case kept == "":
				if plan.added[secret.Metadata.Name] == nil {
					plan.added[secret.Metadata.Name] = map[string]string{}
				}
				plan.added[secret.Metadata.Name][key] = value
			case identity && kept != value:
				other = append(other, key+" of Secret "+secret.Metadata.Name)
			case identity:
				proved = true
			}
		}
	}
	if len(other) > 0 {
		slices.Sort(other)
		return plan, fmt.Errorf("%w: the backup has another %s than the cluster, so its keys can be those of another installation. %s. Nothing changed", ErrSecretConflict, strings.Join(other, ", "), otherInstallSteps)
	}
	if proved || len(plan.absent)+len(plan.added) == 0 {
		return plan, nil
	}

	id, err := base64.StdEncoding.DecodeString(backupID)
	if err != nil {
		return plan, fmt.Errorf("%w: decode the install id: %w", ErrInvalidBackup, err)
	}
	saved := strings.TrimSpace(string(id))
	if saved == "" {
		plan.unproved = manifest.unproved("the backup has no install id")
		return plan, nil
	}
	claims, err := installedLicenseClaims(ctx, k)
	var missing string
	switch {
	case err != nil:
		missing = fmt.Sprintf("the installed licence, which can name the install id, cannot be read (%v)", err)
	case claims.InstallID == "":
		missing = "the installed licence names no install id"
	case claims.InstallID == saved:
		return plan, nil
	default:
		return plan, fmt.Errorf("%w: the backup is of install %s, and the installed licence is for install %s. %s. Nothing changed", ErrSecretConflict, saved, claims.InstallID, otherInstallSteps)
	}
	plan.unproved = manifest.unproved(missing)
	return plan, nil
}

// unproved tells the operator that nothing shows that the backup is of this
// install, what is missing for that, and what the backup says about itself.
func (m backupManifest) unproved(missing string) string {
	made := "at an unknown time"
	if !m.CreatedAt.IsZero() {
		made = "on " + m.CreatedAt.UTC().Format("2006-01-02 15:04 MST")
	}
	return fmt.Sprintf("Nothing shows that the backup is of this install: the cluster has no install id and no encryption key to compare, and %s. "+
		"The backup says that it is of release %s in namespace %s of cluster context %s, made %s. "+
		"The keys of another install cannot read the stored data, and once they are in the cluster, an upgrade stops the Pods that still hold the right keys",
		missing, firstNonEmpty(m.Release, "(not recorded)"), firstNonEmpty(m.Namespace, "(not recorded)"), firstNonEmpty(m.Context, "(not recorded)"), made)
}

// addMissingSecrets adds the saved Secrets and keys that the cluster lacks, and
// changes no value that the cluster has. A backup that nothing shows to be of
// this install needs the confirmation value.
func addMissingSecrets(ctx context.Context, k *kube, in io.Reader, manifest backupManifest, secrets []savedSecret, o restoreOptions) error {
	plan, err := planMissingSecrets(ctx, k, manifest, secrets)
	if err != nil {
		return err
	}
	if plan.unproved != "" {
		if err := confirmDestructive(ctx, k, in, o.yes, o.confirmRelease, plan.unproved); err != nil {
			return err
		}
	}

	if err := restoreSecrets(ctx, k, plan.absent, nil, nil); err != nil {
		return err
	}
	for _, secret := range plan.absent {
		_, _ = fmt.Fprintf(k.stdout, "Secret %s restored in namespace %s\n", secret.Metadata.Name, k.namespace)
	}
	for _, secret := range sortedKeys(plan.added) {
		if err := mergePatchSecret(ctx, k, secret, map[string]any{"data": plan.added[secret]}); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stdout, "Secret %s in namespace %s: added %s; every other key stays\n", secret, k.namespace, strings.Join(sortedKeys(plan.added[secret]), ", "))
	}
	if len(plan.absent)+len(plan.added) == 0 {
		_, _ = fmt.Fprintf(k.stdout, "namespace %s has every Secret and key of the backup; nothing changed\n", k.namespace)
	}
	return nil
}

// warnMissingLicense tells the operator that a restored release has no
// licence Secret.
func warnMissingLicense(ctx context.Context, k *kube, values *chartValues) {
	secret := firstNonEmpty(values.License.ExistingSecret, name(k.release, "license"))
	out, err := k.kubectlIn(ctx, "get", "secret", secret, "--ignore-not-found", "--output=name")
	if err != nil || strings.TrimSpace(string(out)) != "" {
		return
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s (the licence) does not exist: no agent run starts until you run nullify selfhosted license install %s --apply; the backup did not hold the licence Secret\n", secret, LicenseFileName)
}

// restoreTarget returns the values and facts of the release that the restore
// writes to: the installed release, or the one that an install with the saved
// values makes.
func restoreTarget(ctx context.Context, k *kube, installed bool, installArgs []string) (*chartValues, error) {
	if installed {
		return installedRelease(ctx, k)
	}
	plan, err := dryRun(ctx, k, installArgs...)
	if err != nil {
		return nil, err
	}
	return plan.values(k.release)
}

// checkRestorable fails when the release cannot take the databases of the
// backup.
func checkRestorable(values *chartValues, o restoreOptions, databases []string) error {
	if values.facts.ReadonlyPostgres.TokenAuth {
		return fmt.Errorf("%w: restoring database dumps requires PostgreSQL password authentication; use the provider's snapshot restore with cloud token authentication", ErrInvalidOption)
	}
	if o.stamp != "" {
		return nil
	}
	if err := checkDatabaseLayout(values); err != nil {
		return err
	}
	for _, database := range databases {
		if !slices.Contains(values.facts.Databases, database) {
			return fmt.Errorf("%w: the release has no database %s, only %s", ErrInvalidBackup, database, strings.Join(values.facts.Databases, ", "))
		}
	}
	return nil
}

// planRestore makes the checks that can refuse the restore and changes
// nothing. It returns the saved Secrets that exist and the step that loads the
// data.
func planRestore(ctx context.Context, k *kube, values *chartValues, o restoreOptions, databases []string, secrets []savedSecret) (map[string]bool, loadFunc, error) {
	if err := checkRestorable(values, o, databases); err != nil {
		return nil, nil, err
	}
	if o.stamp != "" {
		job, err := planStamp(ctx, k, o.chart, o.stamp, false)
		if err != nil {
			return nil, nil, err
		}
		return nil, func(ctx context.Context, j *journal) error { return restoreStamp(ctx, k, job, j, o.timeout) }, nil
	}
	present, err := presentSecrets(ctx, k, secrets, o.force)
	if err != nil {
		return nil, nil, err
	}
	return present, func(ctx context.Context, _ *journal) error {
		if err := restoreDatabases(ctx, k, values, o.from, databases); err != nil {
			return err
		}
		return restoreRuntimeParams(ctx, k, values, o.from, o.freshRings)
	}, nil
}

// chartOfRestore returns the chart of the upgrade that follows a restore: the
// chart of the installed release, or the chart of the backup when the release
// is absent or older than the backup. cleanup removes a private chart copy.
func (s *settings) chartOfRestore(cmd *cobra.Command, k *kube, o restoreOptions) (chartSource, func(), error) {
	if s.chart != "" {
		chart, err := resolveChart(s.chart, s.version)
		return chart, func() {}, err
	}
	backupVersion := ""
	if o.from != "" {
		backup, err := readBackup(o.from, o.secretsOnly)
		if err != nil {
			return chartSource{}, nil, err
		}
		backupVersion = backup.ChartVersion
	}
	record, err := restoreRecord(cmd.Context(), k)
	if err != nil {
		return chartSource{}, nil, err
	}
	if record != recordHelm && o.pointInTime != "" {
		return chartSource{}, nil, pointInTimeNeedsHelm(k, record)
	}
	if record != recordHelm && o.from == "" {
		return chartSource{}, nil, stampNeedsHelm(cmd.Context(), k, o.stamp)
	}
	if record == recordFacts {
		return chartSource{}, func() {}, nil
	}
	if record == recordHelm {
		metadata, err := readReleaseMetadata(cmd.Context(), k)
		if err != nil {
			return chartSource{}, nil, err
		}
		if backupVersion == "" || semver.Compare("v"+metadata.Version, "v"+backupVersion) >= 0 {
			return s.installedChart(cmd, k)
		}
	}
	return s.chartWithoutRelease(cmd, k, backupVersion)
}

// restoreChart pins the chart of the upgrade that follows the restore. It
// never goes below the installed chart or the chart of the backup, whose
// images know the restored schema.
func restoreChart(ctx context.Context, k *kube, chart chartSource, backupVersion string, installed bool) (chartSource, error) {
	floor := backupVersion
	if installed {
		manifest, err := releaseManifest(ctx, k)
		if err != nil {
			return chart, err
		}
		if floor == "" || semver.Compare("v"+manifest.ChartVersion, "v"+floor) > 0 {
			floor = manifest.ChartVersion
		}
	}
	if chart.version == "" && strings.HasPrefix(chart.ref, "oci://") {
		chart.version = floor
		return chart, nil
	}
	out, err := k.helm(ctx, append([]string{"show", "chart", chart.ref}, chart.versionArgs()...)...)
	if err != nil {
		return chart, fmt.Errorf("read chart %s: %w", withoutURLSecrets(chart.ref), urlSafeError{err})
	}
	var metadata struct {
		Version string `yaml:"version"`
	}
	if err := yaml.Unmarshal(out, &metadata); err != nil {
		return chart, fmt.Errorf("decode chart %s: %w", chart.ref, err)
	}
	if semver.Compare("v"+metadata.Version, "v"+floor) < 0 {
		return chart, fmt.Errorf("%w: chart %s is older than %s, the newest of the installed chart and the backup", ErrInvalidOption, metadata.Version, floor)
	}
	return chart, nil
}

// planStamp renders the chart's restore Job for the in-cluster backup of one
// CronJob run (a folder of <backup.bucket>/snapshots/). With checkOnly, the Job
// reads the backup and loads nothing.
func planStamp(ctx context.Context, k *kube, chart chartSource, stamp string, checkOnly bool) (*chartJob, error) {
	args := append([]string{"upgrade", k.release, chart.ref}, chart.versionArgs()...)
	args = append(args, "--reset-then-reuse-values", "--set", "advanced.backup.restore.stamp="+stamp)
	component := "restore-" + strings.ToLower(stamp)
	if checkOnly {
		args = append(args, "--set", "advanced.backup.restore.checkOnly=true")
		component += "-check"
	}
	plan, err := dryRun(ctx, k, args...)
	if err != nil {
		return nil, err
	}
	document, err := plan.document("Job", name(k.release, component))
	if err != nil {
		return nil, err
	}

	var object map[string]any
	if err := yaml.Unmarshal(document, &object); err != nil {
		return nil, fmt.Errorf("decode the restore Job: %w", err)
	}
	job, err := newChartJob(ctx, k, plan, "", object)
	if err != nil {
		return nil, fmt.Errorf("prepare the restore Job: %w", err)
	}
	return job, nil
}

// loadFunc loads the data of a backup for the operation of the journal.
type loadFunc func(context.Context, *journal) error

// restoreStamp runs the restore Job and records it in the journal, so that a
// repeat after the end of the CLI finds it.
func restoreStamp(ctx context.Context, k *kube, job *chartJob, j *journal, timeout string) error {
	return runRestoreJob(ctx, k, job, timeout, k.stdout, func() error {
		uid, err := k.kubectlIn(ctx, "get", "job", job.name, "--output", "jsonpath={.metadata.uid}")
		if err != nil {
			return fmt.Errorf("read restore Job %s: %w", job.name, err)
		}
		j.RestoreJob = job.name + "/" + strings.TrimSpace(string(uid))
		return j.save(ctx, k, time.Now())
	})
}

// earlierJob returns the restore Job of prior, an unfinished restore of the same
// stamp that this run continues, or "".
func (o restoreOptions) earlierJob(prior *journal) string {
	if o.stamp == "" || o.restoreAgain || !prior.continues(operationRestore) || prior.BackupDir != o.stamp {
		return ""
	}
	return prior.RestoreJob
}

// readRestoreJob returns the Job of a RestoreJob record while it runs or when it
// completed. It returns nil for a Job that failed or is gone, and for another Job
// of the same name.
func readRestoreJob(ctx context.Context, k *kube, record string) (*job, error) {
	jobName, uid, found := strings.Cut(record, "/")
	if !found {
		return nil, nil
	}
	var j job
	if err := k.getJSON(ctx, &j, "job", jobName); err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			return nil, nil
		}
		return nil, fmt.Errorf("read the restore Job of the earlier run: %w", err)
	}
	if j.Metadata.UID != uid || j.Metadata.DeletionTimestamp != "" || j.finished() && !j.condition("Complete") {
		return nil, nil
	}
	return &j, nil
}

// waitRestoreJob waits for the restore Job that an earlier run started, and
// reports whether it loaded the backup. The earlier run stopped the workloads
// before it started the Job, and a stop of the workloads would delete the Job, so
// this comes first.
func waitRestoreJob(ctx context.Context, k *kube, record string) (bool, error) {
	j, err := readRestoreJob(ctx, k, record)
	if err != nil || j == nil {
		return false, err
	}
	if !j.finished() {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Job %s of the earlier run still loads the backup\n", j.Metadata.Name)
		running := chartJob{name: j.Metadata.Name}
		if err := running.wait(ctx, k, k.stdout, jobWaitLimit(j.Spec.ActiveDeadlineSeconds)); err != nil {
			return false, err
		}
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Job %s of the earlier run loaded the backup, so this run does not load it again\n", j.Metadata.Name)
	return true, nil
}

// restoreRecord is installRecord for a restore. It refuses a release whose first
// install helm did not finish: helm refuses the upgrade that ends the restore.
// freeStaleRevision reports a state of helm that cannot be read.
func restoreRecord(ctx context.Context, k *kube) (installRecord, error) {
	record, err := k.installRecord(ctx)
	if err != nil || record != recordHelm {
		return record, err
	}
	if p, err := readPendingRevision(ctx, k); err == nil && p != nil && p.Info.Status == pendingInstall {
		return record, p.explain(ctx, k)
	}
	return record, nil
}

// runRestoreJob runs a Job of planStamp and writes its log to out. It calls
// started when the Job exists, before it waits.
func runRestoreJob(ctx context.Context, k *kube, job *chartJob, timeout string, out io.Writer, started func() error) error {
	if _, err := k.kubectlIn(ctx, "delete", "job", job.name, "--ignore-not-found", "--cascade=foreground", "--timeout="+timeout); err != nil {
		return fmt.Errorf("delete the restore Job of an earlier run: %w", err)
	}
	remove, err := job.createObjects(ctx, k)
	defer remove()
	if err != nil {
		return fmt.Errorf("start restore Job %s: %w", job.name, err)
	}
	if err := k.apply(ctx, job.manifest); err != nil {
		return fmt.Errorf("start restore Job %s: %w", job.name, err)
	}
	if err := started(); err != nil {
		return err
	}
	return job.wait(ctx, k, out, job.limit())
}

func readBackup(dir string, secretsOnly bool) (backupManifest, error) {
	manifest, err := readBackupManifest(dir)
	if err != nil || secretsOnly {
		return manifest, err
	}
	return manifest, manifest.checkDumps(dir, true)
}

func readBackupManifest(dir string) (backupManifest, error) {
	var manifest backupManifest
	data, err := os.ReadFile(filepath.Join(dir, "release.json"))
	if err != nil {
		return manifest, fmt.Errorf("%w: %w", ErrInvalidBackup, err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return manifest, fmt.Errorf("%w: release.json: %w", ErrInvalidBackup, err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretsFile)); err != nil {
		return manifest, fmt.Errorf("%w: the backup does not hold the key Secrets (%s). On an installed release, restore --stamp loads the databases of a scheduled backup without them: %w", ErrInvalidBackup, secretsFile, err)
	}
	return manifest, nil
}

func (manifest backupManifest) checkDumps(dir string, required bool) error {
	if required && len(manifest.Databases) == 0 {
		return fmt.Errorf("%w: release.json names no database; use --secrets-only to recover the key Secrets", ErrInvalidBackup)
	}

	for i, database := range manifest.Databases {
		if database == "" || strings.ContainsAny(database, `/\`) || slices.Contains(manifest.Databases[:i], database) {
			return fmt.Errorf("%w: release.json has an invalid or repeated database name %q", ErrInvalidBackup, database)
		}
		if err := checkDumpFile(filepath.Join(dir, "databases", database+".dump")); err != nil {
			return err
		}
	}
	if manifest.RuntimeParams {
		return checkDumpFile(filepath.Join(dir, runtimeParamsFile))
	}
	return nil
}

func checkDumpFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidBackup, err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("%w: %s must be a nonempty dump file", ErrInvalidBackup, path)
	}
	return nil
}

// openRestoreSecrets decrypts the key Secrets of the backup of a restore. It
// says which private key it uses when no flag names one, and returns its file.
func openRestoreSecrets(ctx context.Context, k *kube, o restoreOptions) ([]savedSecret, string, error) {
	secrets, key, err := openSecrets(ctx, o.from, o.secretsKey)
	if errors.Is(err, errNoSavedKey) {
		return nil, "", fmt.Errorf("%w: %w", ErrInvalidOption, err)
	}
	labelCLISecrets(k.release, secrets)
	if err == nil && o.secretsKey == "" {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: using the private key %s, which opens the key Secrets of the backup\n", key)
	}
	return secrets, key, err
}

// decryptSecrets decrypts the export-secrets.sh file with the operator's
// private key and returns its Secrets without their cluster-assigned fields.
func decryptSecrets(ctx context.Context, path, key string) ([]savedSecret, error) {
	plain, err := capture(ctx, nil, "openssl cms -decrypt", "openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-inkey", key, "-in", path)
	if err != nil {
		return nil, fmt.Errorf("decrypt %s: %w: %w", path, errNotDecrypted, err)
	}
	var list struct {
		Kind  string        `yaml:"kind"`
		Items []savedSecret `yaml:"items"`
	}
	if err := yaml.Unmarshal(plain, &list); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %w: %w", ErrInvalidBackup, path, errNotDecrypted, err)
	}
	if list.Kind == "Secret" {
		var secret savedSecret
		if err := yaml.Unmarshal(plain, &secret); err != nil {
			return nil, fmt.Errorf("%w: decode %s: %w", ErrInvalidBackup, path, err)
		}
		list.Items = []savedSecret{secret}
	}
	if len(list.Items) == 0 {
		return nil, fmt.Errorf("%w: %s holds no Secrets", ErrInvalidBackup, path)
	}
	for i := range list.Items {
		secret := &list.Items[i]
		if secret.Kind != "Secret" || secret.APIVersion != "v1" || secret.Metadata.Name == "" || secret.Data == nil {
			return nil, fmt.Errorf("%w: item %d in %s is not a v1 Secret with a name and data", ErrInvalidBackup, i+1, path)
		}
		if !slices.Contains(restorableSecretTypes, secret.Type) {
			return nil, fmt.Errorf("%w: Secret %s in %s has type %s, which a backup never holds. Nothing changed", ErrInvalidBackup, secret.Metadata.Name, path, secret.Type)
		}
		delete(secret.Metadata.Annotations, "kubectl.kubernetes.io/last-applied-configuration")
	}
	return list.Items, nil
}

// restorableSecretTypes are the Secret types that export-secrets.sh saves.
// A restore refuses others, such as a service account token.
var restorableSecretTypes = []string{"", "Opaque", "kubernetes.io/basic-auth", "kubernetes.io/tls", "kubernetes.io/dockerconfigjson"}

// cliSecretComponents are the Secrets <release>-<component> that the CLI makes.
var cliSecretComponents = []string{"generated", "postgresql", "postgresql-tls", "minio", "minio-tls", "temporal-tls", "internal-tls", "grafana", "license", "setup"}

// labelCLISecrets gives the saved Secrets that the CLI makes the labels and
// annotations that keep them. A scheduled backup saves no metadata.
func labelCLISecrets(release string, secrets []savedSecret) {
	for i := range secrets {
		metadata := &secrets[i].Metadata
		made := slices.ContainsFunc(cliSecretComponents, func(component string) bool { return metadata.Name == name(release, component) })
		if made && len(metadata.Labels)+len(metadata.Annotations) == 0 {
			metadata.Labels, metadata.Annotations = secretMetadata(release)
		}
	}
}

// keepNewerSecrets leaves out the saved licence and image pull Secrets that
// the cluster has. The licence sync, licence install and the pull-credentials
// CronJob rewrite them after the backup, so the cluster holds the newer
// copy: an older licence is refused and an old registry login has expired.
// It leaves out the saved setup record too when the cluster has one, and gives
// the record the cluster of the restore otherwise: setup refuses the record of
// another cluster. It leaves out the certificates that the CLI made for
// another namespace.
func keepNewerSecrets(ctx context.Context, k *kube, secrets []savedSecret) ([]savedSecret, error) {
	var restored []savedSecret
	for _, secret := range secrets {
		if certificateOfOtherNamespace(k, secret) {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: leaving out Secret %s of the backup: its certificate is for another namespace, not %s. The install of the release makes a new one, or nullify selfhosted secrets init --apply\n", secret.Metadata.Name, k.namespace)
			continue
		}
		record := secret.Metadata.Name == setupSecretName(k.release)
		if !record && secret.Type != "kubernetes.io/dockerconfigjson" && secret.Data[licenseSecretKey] == "" {
			restored = append(restored, secret)
			continue
		}
		out, err := k.kubectlIn(ctx, "get", "secret", secret.Metadata.Name, "--ignore-not-found", "--output=name")
		if err != nil {
			return nil, fmt.Errorf("read Secret %s: %w", secret.Metadata.Name, err)
		}
		if strings.TrimSpace(string(out)) == "" {
			if record {
				if secret, err = moveSetupRecord(ctx, k, secret); err != nil {
					return nil, err
				}
			}
			restored = append(restored, secret)
			continue
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: keeping the current Secret %s; the copy in the backup is older\n", secret.Metadata.Name)
	}
	return restored, nil
}

// certificateOfOtherNamespace reports a saved certificate that secrets init
// made for the Services of another namespace: the clients of these Services
// refuse it here.
func certificateOfOtherNamespace(k *kube, secret savedSecret) bool {
	made := []string{name(k.release, "postgresql-tls"), name(k.release, "minio-tls"), name(k.release, "temporal-tls"), name(k.release, "internal-tls")}
	if !slices.Contains(made, secret.Metadata.Name) {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(secret.Data["tls.crt"])
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	services := slices.DeleteFunc(slices.Clone(certificate.DNSNames), func(host string) bool { return !strings.HasSuffix(host, ".svc") })
	return len(services) > 0 && !slices.ContainsFunc(services, func(host string) bool { return strings.HasSuffix(host, "."+k.namespace+".svc") })
}

// moveSetupRecord returns the saved setup Secret with the cluster of k in its
// record. It keeps the fields that this CLI does not know.
func moveSetupRecord(ctx context.Context, k *kube, secret savedSecret) (savedSecret, error) {
	raw, err := base64.StdEncoding.DecodeString(secret.Data[setupStateKey])
	if err != nil {
		return savedSecret{}, fmt.Errorf("%w: decode %s of Secret %s: %w", ErrInvalidBackup, setupStateKey, secret.Metadata.Name, err)
	}
	var record map[string]any
	if err := json.Unmarshal(raw, &record); err != nil {
		return savedSecret{}, fmt.Errorf("%w: decode %s of Secret %s: %w", ErrInvalidBackup, setupStateKey, secret.Metadata.Name, err)
	}

	id, err := clusterID(ctx, k)
	if err != nil {
		return savedSecret{}, err
	}
	if record["clusterId"] == id {
		return secret, nil
	}
	record["clusterId"], record["context"] = id, k.context
	if raw, err = json.Marshal(record); err != nil {
		return savedSecret{}, fmt.Errorf("encode %s of Secret %s: %w", setupStateKey, secret.Metadata.Name, err)
	}

	secret.Data = maps.Clone(secret.Data)
	secret.Data[setupStateKey] = base64.StdEncoding.EncodeToString(raw)
	return secret, nil
}

// readPresentSecret reads a Secret of the cluster in the form of a saved one.
func readPresentSecret(ctx context.Context, k *kube, secretName string) (savedSecret, bool, error) {
	var current savedSecret
	out, err := k.kubectlIn(ctx, "get", "secret", secretName, "--ignore-not-found", "--output=json")
	if err != nil {
		return current, false, fmt.Errorf("read Secret %s: %w", secretName, err)
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		return current, false, nil
	}
	if err := json.Unmarshal(out, &current); err != nil {
		return current, false, fmt.Errorf("decode Secret %s: %w", secretName, err)
	}
	return current, true, nil
}

// presentSecrets returns the saved Secrets that the cluster has. One with
// other data is a conflict, unless force is set. A backup from before one of
// the workerKeys keeps the one of the cluster, and a saved Secret without
// metadata gets the type and the metadata of the cluster.
func presentSecrets(ctx context.Context, k *kube, secrets []savedSecret, force bool) (map[string]bool, error) {
	present := map[string]bool{}
	var conflicts, dataKeys []string
	for i, secret := range secrets {
		current, found, err := readPresentSecret(ctx, k, secret.Metadata.Name)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		present[secret.Metadata.Name] = true
		if len(secret.Metadata.Labels)+len(secret.Metadata.Annotations) == 0 {
			secrets[i].Type, secrets[i].Metadata = current.Type, current.Metadata
		}
		for _, name := range workerKeys {
			if key := current.Data[name]; key != "" && secret.Data[name] == "" {
				secret.Data[name] = key
			}
		}
		if !maps.Equal(current.Data, secret.Data) {
			conflicts = append(conflicts, secret.Metadata.Name)
			if replacesDataKey(current.Data, secret.Data) {
				dataKeys = append(dataKeys, secret.Metadata.Name)
			}
		}
	}
	if len(conflicts) > 0 && !force {
		warning := "None of them holds a key that encrypts stored data"
		if len(dataKeys) > 0 {
			warning = strings.Join(dataKeys, ", ") + " holds keys that encrypt stored credentials: the keys must fit the data in the databases"
		}
		return nil, fmt.Errorf("%w: %s. %s. --force replaces them and keeps each one as <name>%s. Nothing changed", ErrSecretConflict, strings.Join(conflicts, ", "), warning, savedSecretSuffix)
	}
	return present, nil
}

// restoreSecrets creates the saved Secrets and replaces the present ones. The
// labels and annotations stay, so helm adopts them.
func restoreSecrets(ctx context.Context, k *kube, secrets []savedSecret, present map[string]bool, record func(secret, saved string) error) error {
	for _, secret := range secrets {
		verb := "create"
		if present[secret.Metadata.Name] {
			verb = "replace"
			saved, err := saveReplacedSecret(ctx, k, secret)
			if err != nil {
				return err
			}
			if saved != "" && record != nil {
				if err := record(secret.Metadata.Name, saved); err != nil {
					return err
				}
			}
		}
		manifest, err := json.Marshal(secret)
		if err != nil {
			return fmt.Errorf("encode Secret %s: %w", secret.Metadata.Name, err)
		}
		if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl "+verb, "kubectl", k.kubectlArgs([]string{"--namespace", k.namespace, verb, "--filename", "-"})...); err != nil {
			return fmt.Errorf("restore Secret %s: %w", secret.Metadata.Name, err)
		}
	}
	return nil
}

const savedSecretSuffix = "-before-restore"

// saveReplacedSecret copies the current data of a Secret that a restore
// replaces with other data, without the labels of the release, so a purge
// keeps it, and returns the name of the copy. It never overwrites a copy: the
// keys in it can be the only ones that read the current data.
func saveReplacedSecret(ctx context.Context, k *kube, replacement savedSecret) (string, error) {
	secretName := replacement.Metadata.Name
	var current savedSecret
	if err := k.getJSON(ctx, &current, "secret", secretName); err != nil {
		return "", fmt.Errorf("read Secret %s: %w", secretName, err)
	}
	if maps.Equal(current.Data, replacement.Data) {
		return "", nil
	}

	copyName := secretName + savedSecretSuffix
	earlier, err := k.kubectlIn(ctx, "get", "secret", copyName, "--ignore-not-found", "--output=json")
	if err != nil {
		return "", fmt.Errorf("read Secret %s: %w. Nothing was replaced", copyName, err)
	}
	if len(strings.TrimSpace(string(earlier))) > 0 {
		var saved savedSecret
		if err := json.Unmarshal(earlier, &saved); err != nil {
			return "", fmt.Errorf("decode Secret %s: %w. Nothing was replaced", copyName, err)
		}
		if maps.Equal(saved.Data, current.Data) {
			return copyName, nil
		}
		copyName = secretName + "-" + time.Now().UTC().Format("20060102150405") + savedSecretSuffix
	}

	copied := savedSecret{APIVersion: "v1", Kind: "Secret", Type: current.Type, Data: current.Data}
	copied.Metadata.Name = copyName
	manifest, err := json.Marshal(copied)
	if err != nil {
		return "", fmt.Errorf("encode Secret %s: %w", copyName, err)
	}
	if err := k.create(ctx, manifest); err != nil {
		return "", fmt.Errorf("save the current Secret %s before the restore replaces it: %w. It was not replaced", secretName, err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: saved the current data of Secret %s as Secret %s; delete it when the restored release works\n",
		secretName, copyName)
	return copyName, nil
}

// replacesDataKey reports whether the replacement changes or removes a key
// that encrypts or wraps stored data in the databases.
func replacesDataKey(current, replacement map[string]string) bool {
	for key, value := range current {
		if isDataEncryptionKey(key) && replacement[key] != value {
			return true
		}
	}
	return false
}

func isDataEncryptionKey(key string) bool {
	return strings.HasSuffix(key, "encryption-key") ||
		slices.Contains(encryptionKeys, key) ||
		key == "gitmirror-signing-scope-key"
}

// recordSavedSecret writes the copy of a Secret to the journal before the
// restore replaces it. The first copy of a run that continues stays: it holds
// the data from before the restore.
func (j *journal) recordSavedSecret(ctx context.Context, k *kube, secret, saved string) error {
	if j.SavedSecrets[secret] != "" {
		return nil
	}
	if j.SavedSecrets == nil {
		j.SavedSecrets = map[string]string{}
	}
	j.SavedSecrets[secret] = saved
	return j.save(ctx, k, time.Now())
}

// putBackSecrets puts back the Secrets that a restore replaced, when it
// stopped before it loaded the databases: the workloads then need the keys
// from before the restore.
func putBackSecrets(ctx context.Context, k *kube, j *journal) error {
	if len(j.SavedSecrets) == 0 || j.LoadStarted || j.stepDone(stepRestore) {
		return nil
	}
	for _, secretName := range sortedKeys(j.SavedSecrets) {
		saved := j.SavedSecrets[secretName]
		var before, current savedSecret
		if err := k.getJSON(ctx, &before, "secret", saved); err != nil {
			return fmt.Errorf("put Secret %s back from %s: %w", secretName, saved, err)
		}
		if err := k.getJSON(ctx, &current, "secret", secretName); err != nil {
			return fmt.Errorf("put Secret %s back from %s: %w", secretName, saved, err)
		}
		current.Data = before.Data
		manifest, err := json.Marshal(current)
		if err != nil {
			return fmt.Errorf("encode Secret %s: %w", secretName, err)
		}
		if err := k.replace(ctx, manifest); err != nil {
			return fmt.Errorf("put Secret %s back from %s: %w", secretName, saved, err)
		}
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the databases are unchanged, so the Secrets from before the restore are back: %s\n", strings.Join(sortedKeys(j.SavedSecrets), ", "))
	j.SavedSecrets = nil
	return nil
}

// checkKeysFitData refuses to start the workloads when a restore replaced
// Secrets and stopped while it loaded the databases: nobody knows then which
// keys the data needs.
func (j *journal) checkKeysFitData() error {
	if j == nil || len(j.SavedSecrets) == 0 || !j.halfRestored() || !j.unfinished() {
		return nil
	}
	return fmt.Errorf("%w: the restore replaced key Secrets and stopped while it loaded the databases, so the workloads could fail to read the stored credentials. "+
		"Run the same nullify selfhosted restore command again: it loads the databases to the end. The keys from before are in Secrets %s",
		ErrUnfinishedJournal, strings.Join(slices.Sorted(maps.Values(j.SavedSecrets)), ", "))
}

// checkBackupFiles reads the description of a backup, checks that the backup
// is of the release name of k, and checks its files against the checksums.
func checkBackupFiles(k *kube, o restoreOptions) (backupManifest, error) {
	manifest, err := readBackup(o.from, o.secretsOnly)
	if err != nil {
		return manifest, err
	}
	if manifest.Release != "" && manifest.Release != k.release {
		return manifest, fmt.Errorf("%w: --release: the backup holds the data and key Secrets of release %s, not %s. A restore keeps the release name, also in another namespace or cluster: use --release %s. Nothing changed",
			ErrInvalidOption, manifest.Release, k.release, shellWord(manifest.Release))
	}
	switch err := verifyRestoreChecksums(o.from, o.secretsOnly); {
	case errors.Is(err, ErrNoChecksums):
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: backup %s has no %s, so its files cannot be checked; a CLI before checksums wrote it\n", o.from, checksumsFile)
	case err != nil:
		return manifest, fmt.Errorf("%w. The backup is damaged: restore from another backup. Nothing changed", err)
	}
	return manifest, nil
}

// readSavedValues sets savedValues to the values file of the backup: the one of
// its folder, or a private copy of the values that setup keeps in its Secret.
// The returned function removes the copy.
func (o *restoreOptions) readSavedValues(secrets []savedSecret) (func(), error) {
	keep := func() {}
	path := filepath.Join(o.from, "values.yaml")
	if _, err := os.Stat(path); err == nil {
		o.savedValues = path
		return keep, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return keep, fmt.Errorf("read the values of the backup: %w", err)
	}

	for _, secret := range secrets {
		if !strings.HasSuffix(secret.Metadata.Name, "-setup") || secret.Data[setupValuesKey] == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(secret.Data[setupValuesKey])
		if err != nil {
			return keep, fmt.Errorf("%w: decode %s of Secret %s: %w", ErrInvalidBackup, setupValuesKey, secret.Metadata.Name, err)
		}
		dir, err := os.MkdirTemp("", "nullify-values-")
		if err != nil {
			return keep, fmt.Errorf("create a folder for the values of the backup: %w", err)
		}
		remove := func() { _ = os.RemoveAll(dir) }
		o.savedValues = filepath.Join(dir, "values.yaml")
		return remove, writePrivate(o.savedValues, raw)
	}
	return keep, nil
}

// checkSavedValues refuses to install a release without its values, and values
// files that change those of the backup.
func (o restoreOptions) checkSavedValues(k *kube) error {
	switch {
	case o.savedValues != "" && len(o.values) > 0 && !o.rehearsal:
		return errChangedValues(k)
	case o.savedValues == "" && o.rehearsal:
		return fmt.Errorf("%w: the backup does not hold the values of its installation, so a rehearsal cannot compare the addresses. Nothing changed", ErrInvalidOption)
	case o.savedValues == "" && len(o.values) == 0:
		return fmt.Errorf("%w: the backup does not hold the values of the release. Give the values files of your Git repository with -f. Nothing changed", ErrInvalidOption)
	}
	return nil
}

// errChangedValues refuses values files over the values of a backup, and tells
// how to restore with changed values.
func errChangedValues(k *kube) error {
	return fmt.Errorf("%w: restore uses the values of the backup, or those of the installed release. Values files (-f) go only with --rehearsal. "+
		"To restore with changed values, run these commands: nullify selfhosted restore --from <dir> --secrets-only --yes --apply; "+
		"nullify selfhosted setup -f <values file> --apply; nullify selfhosted restore --from <dir> --apply. Give each command --release %s --namespace %s. Nothing changed",
		ErrInvalidOption, k.release, k.namespace)
}

// errInstalledValues refuses values files for a release that exists.
func (o restoreOptions) errInstalledValues(k *kube) error {
	if !o.rehearsal {
		return errChangedValues(k)
	}
	return fmt.Errorf("%w: release %s is installed and keeps its values, so a restore takes no values files (-f). Run the same command without -f, or rehearse in another namespace or cluster", ErrInvalidOption, k.release)
}

// needsNoConfirmation reports a restore that replaces nothing: one of only the
// missing Secrets and keys, which asks by itself when nothing shows that the
// backup is of this install, or one that only adds Secrets which do not exist and
// that --yes confirms.
func (o restoreOptions) needsNoConfirmation() bool {
	return o.onlyMissing || o.yes && o.secretsOnly && !o.force
}

// confirmRestore asks for the confirmation value of the install unless a flag
// confirmed the restore.
func confirmRestore(ctx context.Context, k *kube, in io.Reader, o restoreOptions, question string) error {
	if o.needsNoConfirmation() {
		return nil
	}
	return confirmDestructive(ctx, k, in, o.yes, o.confirmRelease, question)
}

// restoreInstallArgs are the helm arguments that install the release of a
// backup, with values files over the saved values. The workloads stay stopped:
// on empty databases they would act as the production installation.
func restoreInstallArgs(k *kube, o restoreOptions, files []string) []string {
	args := append([]string{"upgrade", "--install", k.release, o.chart.ref}, o.chart.versionArgs()...)
	if o.savedValues != "" {
		args = append(args, "--values", o.savedValues)
	}
	for _, file := range files {
		args = append(args, "--values", file)
	}
	return append(args, "--set", maintenanceModeValue+"="+maintenanceStopped)
}

// restoreDatabases restores each dump in one transaction from a toolbox Pod.
// The transaction first drops the tables, views, sequences and types of the
// schemas of the dump, so the dump replaces the database. Without that, an
// object that a migration made after the backup stays: a foreign key from it
// stops the restore, and a table without one stops the next run of its
// migration.
func restoreDatabases(ctx context.Context, k *kube, values *chartValues, dir string, databases []string) error {
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	for i, database := range databases {
		started := time.Now()
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: restoring database %s (%d of %d)\n", database, i+1, len(databases))
		if err := restoreDatabase(ctx, k, box, values, dir, database); err != nil {
			if i == 0 {
				return fmt.Errorf("%w. Check database %s before you retry. No other database was touched", err, database)
			}
			return fmt.Errorf("%w. Restored databases %s. Check database %s before you retry. No later database was touched", err,
				strings.Join(databases[:i], ", "), database)
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: restored database %s in %s\n", database, time.Since(started).Round(time.Second))
	}
	return nil
}

// restoreDatabase restores one dump in one transaction, which a failure does
// not commit.
func restoreDatabase(ctx context.Context, k *kube, box *toolbox, values *chartValues, dir, database string) error {
	path := filepath.Join(dir, "databases", database+".dump")
	toc, err := box.dumpTOC(ctx, path)
	if err != nil {
		return fmt.Errorf("read the table of contents of the dump of %s: %w", database, err)
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open dump of %s: %w", database, err)
	}
	info, err := file.Stat()
	if err != nil {
		return errors.Join(fmt.Errorf("read the size of the dump of %s: %w", database, err), file.Close())
	}
	before, after := clearSchemasSQL(tocSchemas(toc)), ""
	if database == values.Advanced.PostgreSQL.Databases.App {
		before, after = values.facts.LicenseStateSQL.Keep+" "+before, values.facts.LicenseStateSQL.Merge
	}
	if owners := parseDumpNeeds(toc).owners; len(owners) > 0 {
		before, after = makeOwnersSQL(owners)+before, strings.TrimSpace(after+" "+adoptOwnersBlock)
	}
	restoreErr := box.loadDump(ctx, file, info.Size(), "restore of database "+database, databaseScript(restoreScript, values, database, before, after)...)
	if err := errors.Join(restoreErr, file.Close()); err != nil {
		return fmt.Errorf("restore database %s: %w", database, err)
	}
	return nil
}

// restoreRuntimeParams loads the key rings of the backup into the runtime server
// of the release, or into the app database that now holds them. The rings of a
// running installation have every version, so they stay unless fresh is set: a
// new installation cannot read the stored credentials with its own rings. A
// backup without the file has them in the dump of the app database.
func restoreRuntimeParams(ctx context.Context, k *kube, values *chartValues, dir string, fresh bool) error {
	runtime, app := values.runtimeServer(), values.Advanced.PostgreSQL.Databases.App
	path := filepath.Join(dir, runtimeParamsFile)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if runtime == "" {
			return nil
		}
		path = filepath.Join(dir, "databases", app+".dump")
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open the key rings of the backup: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("read the size of %s: %w", path, err)
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	conflict := "DO NOTHING"
	if fresh || runtime == "" {
		conflict = "DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = EXCLUDED.updated_at"
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: restoring the key rings on %s\n", firstNonEmpty(runtime, values.facts.PostgresHost, "the PostgreSQL of the release"))
	if err := box.loadDump(ctx, file, info.Size(), "restore of the key rings", databaseScript(runtimeRestoreScript, values, app, mergeRuntimeParamsSQL+conflict+";", runtime)...); err != nil {
		return fmt.Errorf("restore the key rings: %w", err)
	}
	return nil
}

// mergeRuntimeParamsSQL copies the rows of the backup. The caller adds what
// happens to a row that exists.
const mergeRuntimeParamsSQL = "INSERT INTO public.runtime_params (id, name, ciphertext, created_at, updated_at) " +
	"SELECT id, name, ciphertext, created_at, updated_at FROM pg_temp.restored_runtime_params ON CONFLICT (name) "

// runtimeRestoreScript loads the rows of the table runtime_params of the dump
// into a temporary table of the database $1 on the server $3, and then runs the
// SQL $2, in one transaction. Its output ends as that of restoreScript.
const runtimeRestoreScript = `set -o pipefail; export PGHOST="${3:-$PGHOST}"; ` +
	`{ printf 'SET client_min_messages = warning;\nCREATE TEMP TABLE restored_runtime_params (LIKE public.runtime_params INCLUDING DEFAULTS) ON COMMIT DROP;\n'; ` +
	`{ pg-tool sql "$1" - --data-only --table=runtime_params || printf '\n\\.\n\\restore_failed\n'; } | sed 's/^COPY public\.runtime_params /COPY pg_temp.restored_runtime_params /'; printf '%s\n' "$2"; } | ` +
	`psql -X -q -v ON_ERROR_STOP=1 --single-transaction --output=/dev/null --file=- --dbname="$1"; status=$?; ` +
	drainStdin + `; printf '\n` + tocMarker + `%s\n' "$status"; wait; exit "$status"`

// The catalogs of the table of contents entries that name a schema of the
// dump: pg_namespace (schemas), pg_class (tables, views, sequences), pg_type
// (types, domains) and pg_proc (functions, procedures, aggregates).
const (
	pgNamespaceCatalog = "2615"
	pgClassCatalog     = "1259"
	pgTypeCatalog      = "1247"
	pgProcCatalog      = "1255"
)

// restoreScript streams the dump as SQL into one psql transaction after the
// SQL that clears the schemas ($2) of the database $1, and before the SQL $3. pg-tool writes SQL that
// the version of the server accepts. An image without it has only one client,
// whose script sets transaction_timeout, which a version 16 server refuses, and
// changes extensions, which only their owner can do. Both come before the data.
// When the dump cannot be read, it ends a COPY that may be open and gives psql
// an unknown command, so psql stops and the transaction does not commit. The
// first line turns off the notices of PostgreSQL, one for each object that the
// clearing drops. The last line of the output has the exit code of psql, and
// what psql did not read of the dump is read after it.
const restoreScript = `set -o pipefail; ` +
	`script() { if command -v pg-tool >/dev/null; then pg-tool sql "$1" - --clean --if-exists; ` +
	`else pg_restore --clean --if-exists --file=- | sed -E '1,/^COPY .* FROM stdin;$/{/^SET transaction_timeout = 0;$/d;/^(DROP|COMMENT ON) EXTENSION /d;}'; fi; }; ` +
	`{ printf 'SET client_min_messages = warning;\n%s\n' "$2"; script "$1" || printf '\n\\.\n\\restore_failed\n'; [ -z "$3" ] || printf '%s\n' "$3"; } | ` +
	`psql -X -q -v ON_ERROR_STOP=1 --single-transaction --output=/dev/null --file=- --dbname="$1"; status=$?; ` +
	drainStdin + `; printf '\n` + tocMarker + `%s\n' "$status"; wait; exit "$status"`

// makeOwnersSQL makes the owners of the dump that the server does not have, so
// that the dump loads. The backup of a database service names the owner role of
// that service, which the server in the cluster does not have. Only a superuser
// can make them and take over their objects. For another role the dump fails, as
// it names the missing role.
func makeOwnersSQL(owners []string) string {
	return "SELECT set_config('nullify.restore_owners', '" + strings.ReplaceAll(strings.Join(owners, ","), "'", "''") + "', true); " + makeOwnersBlock
}

// makeOwnersBlock reads the owners, comma separated, from the setting
// nullify.restore_owners, and leaves in it the ones that it made.
const makeOwnersBlock = "DO $owners$ DECLARE made text[]; owner_name text; BEGIN " +
	"SELECT coalesce(array_agg(o), '{}') INTO made FROM unnest(string_to_array(current_setting('nullify.restore_owners'), ',')) o " +
	"WHERE NOT EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname = o) AND (SELECT rolsuper FROM pg_roles WHERE rolname = current_user); " +
	"FOREACH owner_name IN ARRAY made LOOP EXECUTE format('CREATE ROLE %I NOLOGIN', owner_name); END LOOP; " +
	"PERFORM set_config('nullify.restore_owners', array_to_string(made, ','), true); END $owners$; "

// adoptOwnersBlock gives the objects and the default privileges of the owners
// that makeOwnersBlock made to the owner of the database, and drops these
// owners: the bundled Temporal signs in as the owner of its databases. The
// restoring role gets the default privileges too, because the migrations make
// the new tables as that role. The
// dump empties search_path, and every name here is in pg_catalog.
const adoptOwnersBlock = "DO $owners$ DECLARE owner_name text; command text; new_owner text := (SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()); BEGIN " +
	"FOREACH owner_name IN ARRAY string_to_array(current_setting('nullify.restore_owners'), ',') LOOP " +
	"FOR command IN SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I%s GRANT %s ON %s TO %s%s', m.maker, CASE WHEN n.nspname IS NULL THEN '' ELSE format(' IN SCHEMA %I', n.nspname) END, a.privilege_type, " +
	"CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS' WHEN 'T' THEN 'TYPES' WHEN 'n' THEN 'SCHEMAS' ELSE 'LARGE OBJECTS' END, " +
	"CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(a.grantee)) END, CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END) " +
	"FROM pg_default_acl d JOIN pg_roles r ON r.oid = d.defaclrole LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace, aclexplode(d.defaclacl) a, (SELECT new_owner UNION SELECT current_user::text) m(maker) " +
	"WHERE r.rolname = owner_name AND a.grantee <> d.defaclrole LOOP EXECUTE command; END LOOP; " +
	"EXECUTE format('REASSIGN OWNED BY %I TO %I', owner_name, new_owner); EXECUTE format('DROP OWNED BY %I', owner_name); EXECUTE format('DROP ROLE %I', owner_name); " +
	"RAISE WARNING 'role % owns objects of the backup and does not exist on this server: role % owns them now', owner_name, new_owner; " +
	"END LOOP; END $owners$;"

// tocSchemas parses the pg_restore --list lines "id; catalog oid KIND schema
// name owner" and returns the sorted schemas that the dump creates or puts a
// table, view, sequence, type or routine in.
func tocSchemas(toc string) []string {
	var schemas []string
	for _, line := range strings.Split(toc, "\n") {
		line = strings.TrimSpace(line)
		_, entry, ok := strings.Cut(line, "; ")
		if !ok || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(entry)
		if len(fields) < 5 {
			continue
		}
		var schema string
		switch fields[0] {
		case pgNamespaceCatalog:
			schema = fields[4]
		case pgClassCatalog, pgTypeCatalog, pgProcCatalog:
			schema = fields[3]
			if fields[2] == "MATERIALIZED" || fields[2] == "FOREIGN" {
				if len(fields) < 6 {
					continue
				}
				schema = fields[4]
			}
		}
		if schema != "" && schema != "-" && !slices.Contains(schemas, schema) {
			schemas = append(schemas, schema)
		}
	}
	slices.Sort(schemas)
	return schemas
}

// clearSchemasSQL makes the database ready for a dump with schemas. It drops
// each other schema, and the routines, tables, views, sequences and types of
// schemas, so the dump creates them again. It keeps the system schemas,
// public, the objects of extensions and the schemas of extensions, and the
// sequences of identity and serial columns, which go with their tables.
func clearSchemasSQL(schemas []string) string {
	if len(schemas) == 0 {
		return ""
	}
	return "SELECT set_config('nullify.restore_schemas', '" + strings.ReplaceAll(strings.Join(schemas, ","), "'", "''") + "', true); " + clearSchemasBlock
}

// clearSchemasBlock drops the objects that clearSchemasSQL names. It reads the
// schemas of the dump, comma separated, from the setting
// nullify.restore_schemas, and makes every DROP command before it runs one.
const clearSchemasBlock = "DO $restore$ DECLARE schemas text[] := string_to_array(current_setting('nullify.restore_schemas'), ','); commands text[]; command text; BEGIN " +
	"SELECT coalesce(array_agg(c.command ORDER BY c.step), '{}') INTO commands FROM (" +
	"SELECT 1 AS step, format('DROP SCHEMA IF EXISTS %I CASCADE', n.nspname) AS command FROM pg_namespace n " +
	"WHERE NOT (n.nspname = ANY (schemas)) AND n.nspname <> 'public' AND n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' " +
	"AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_namespace'::regclass AND d.objid = n.oid AND d.deptype = 'e') " +
	"AND NOT EXISTS (SELECT 1 FROM pg_extension e WHERE e.extnamespace = n.oid) " +
	"UNION ALL SELECT 2, format('DROP ROUTINE IF EXISTS %I.%I(%s) CASCADE', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)) " +
	"FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = ANY (schemas) " +
	"AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype IN ('e', 'i')) " +
	"UNION ALL SELECT 3, format('DROP %s IF EXISTS %I.%I CASCADE', CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' " +
	"WHEN 'f' THEN 'FOREIGN TABLE' WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END, n.nspname, c.relname) " +
	"FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ANY (schemas) AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S') " +
	"AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype IN ('e', 'a', 'i')) " +
	"UNION ALL SELECT 4, format('DROP %s IF EXISTS %I.%I CASCADE', CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END, n.nspname, t.typname) " +
	"FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace LEFT JOIN pg_class c ON c.oid = t.typrelid " +
	"WHERE n.nspname = ANY (schemas) AND t.typtype IN ('c', 'd', 'e', 'r') AND (t.typrelid = 0 OR c.relkind = 'c') " +
	"AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')" +
	") c; FOREACH command IN ARRAY commands LOOP EXECUTE command; END LOOP; END $restore$;"
