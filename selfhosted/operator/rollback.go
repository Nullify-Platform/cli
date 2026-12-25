package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// rollbackOptions are the inputs of nullify selfhosted rollback.
type rollbackOptions struct {
	backupDir      string
	timeout        string
	timeoutGiven   bool
	apply          bool
	yes            bool
	restoreAgain   bool
	confirmRelease string
	// confirmed is true for the automatic rollback of a failed upgrade, which
	// asks nobody.
	confirmed bool
}

// helmRevision is one revision of helm history.
type helmRevision struct {
	Revision   int    `json:"revision"`
	Status     string `json:"status"`
	Chart      string `json:"chart"`
	AppVersion string `json:"app_version"`
	// current is true when no later revision exists.
	current bool
	// lastChart is the chart of the last revision.
	lastChart string
}

// readHelmHistory returns the revisions that helm keeps of the release, the
// newest one last.
func readHelmHistory(ctx context.Context, k *kube) ([]helmRevision, error) {
	out, err := k.helm(ctx, "history", k.release, "--max", "256", "--output", "json")
	if err != nil {
		return nil, fmt.Errorf("read the helm history of release %s: %w", k.release, err)
	}
	var history []helmRevision
	if err := json.Unmarshal(out, &history); err != nil {
		return nil, fmt.Errorf("decode helm history: %w", err)
	}
	return history, nil
}

// rollbackRevision returns the helm revision of the backup, after it checks
// that the revision runs the chart of the backup. It can be the current
// revision only when prior changed the databases before helm made a revision.
func rollbackRevision(ctx context.Context, k *kube, manifest backupManifest, prior *journal) (helmRevision, error) {
	if manifest.Revision == 0 {
		return helmRevision{}, fmt.Errorf("%w: release.json of the backup records no helm revision", ErrInvalidBackup)
	}
	history, err := readHelmHistory(ctx, k)
	if err != nil {
		return helmRevision{}, err
	}
	index := slices.IndexFunc(history, func(r helmRevision) bool { return r.Revision == manifest.Revision })
	if index < 0 {
		return helmRevision{}, fmt.Errorf("%w: helm keeps no revision %d of release %s (helm history --max); use nullify selfhosted restore --from with the chart of the backup", ErrInvalidBackup, manifest.Revision, k.release)
	}
	revision := history[index]
	if manifest.ChartVersion != "" && !strings.HasSuffix(revision.Chart, "-"+manifest.ChartVersion) {
		return helmRevision{}, fmt.Errorf("%w: helm revision %d runs chart %s, the backup was taken on chart %s", ErrInvalidBackup, revision.Revision, revision.Chart, manifest.ChartVersion)
	}
	last := history[len(history)-1]
	revision.current, revision.lastChart = last.Revision <= revision.Revision, last.Chart
	if changed := prior.continues(operationUpgrade, operationRollback) && !prior.beforeHelm(); revision.current && !changed {
		return helmRevision{}, fmt.Errorf("%w: revision %d of the backup is the current revision of release %s; nothing to roll back", ErrInvalidOption, revision.Revision, k.release)
	}
	return revision, nil
}

// rollback reverts the data and the chart of the release to a backup that
// nullify selfhosted upgrade took: it stops what writes to the databases,
// restores the database dumps, rolls helm back to the revision of the backup
// and starts the workloads again. It is the one path that takes the chart
// back below the installed one, because it takes the data back too.
func rollback(ctx context.Context, k *kube, in io.Reader, o rollbackOptions) error {
	manifest, err := readBackup(o.backupDir, false)
	if err != nil {
		return err
	}
	if o.backupDir, err = filepath.Abs(o.backupDir); err != nil {
		return fmt.Errorf("find the backup folder: %w", err)
	}
	if manifest.Release != "" && (manifest.Release != k.release || manifest.Namespace != k.namespace) {
		return fmt.Errorf("%w: the backup is of release %s in namespace %s, not %s in %s", ErrInvalidBackup, manifest.Release, manifest.Namespace, k.release, k.namespace)
	}
	if err := verifyChecksums(o.backupDir); err != nil {
		if errors.Is(err, ErrNoChecksums) {
			return fmt.Errorf("%w; rollback restores only a backup whose files it can check. Check the files yourself and use nullify selfhosted restore --from", err)
		}
		return err
	}
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		return err
	}
	if o.apply {
		if err := detectReleaseOwner(ctx, k).checkRecovery(ctx, k); err != nil {
			return err
		}
	}
	if !installed {
		return fmt.Errorf("%w: %s in namespace %s; use nullify selfhosted restore --from", ErrReleaseMissing, k.release, k.namespace)
	}
	prior, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	if prior.madeTooLate(manifest.CreatedAt) {
		prior.BackupTooLate = prior.BackupTooLate || o.backupDir == prior.BackupDir
		return fmt.Errorf("%w: the backup in %s was made after the migrations of the unfinished upgrade started, so it holds the new schema, which the earlier release cannot use: %s", ErrInvalidOption, o.backupDir, prior.nextStep(k))
	}
	revision, err := rollbackRevision(ctx, k, manifest, prior)
	if err != nil {
		return err
	}
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	if values.facts.ReadonlyPostgres.TokenAuth {
		return fmt.Errorf("%w: restoring database dumps requires PostgreSQL password authentication; restore the provider snapshot, run nullify selfhosted migrate reset-runtime --apply, then %s", ErrInvalidOption, k.helmHint(fmt.Sprintf("rollback %s %d", k.release, revision.Revision))+". The databases must be back first: the earlier release cannot use the new schema")
	}
	if err := checkDatabaseLayout(values); err != nil {
		return err
	}
	for _, database := range manifest.Databases {
		if !slices.Contains(values.facts.Databases, database) {
			return fmt.Errorf("%w: the release has no database %s, only %s", ErrInvalidBackup, database, strings.Join(values.facts.Databases, ", "))
		}
	}
	sum, err := fileSHA256(filepath.Join(o.backupDir, checksumsFile))
	if err != nil {
		return fmt.Errorf("read %s: %w", checksumsFile, err)
	}
	if prior.unfinished() && !prior.continues(operationUpgrade, operationRollback) {
		return refuseUnfinished(ctx, k)
	}
	pending, err := readPendingRevision(ctx, k)
	if err != nil {
		return err
	}
	if pending != nil {
		if err := pending.checkStale(k, prior, o.timeout, time.Now()); err != nil {
			return err
		}
	}
	last, _, err := readHelmState(ctx, k)
	if err != nil {
		return err
	}
	added, err := readNewObjects(ctx, k, last, revision.Revision)
	if err != nil {
		return err
	}
	keepData, err := keepsRestoredData(prior, operationRollback, backupIdentity{dir: o.backupDir, sha256: sum}, o.restoreAgain)
	if err != nil {
		return err
	}

	data := fmt.Sprintf("replace the databases %s with the backup of %s", strings.Join(manifest.Databases, ", "), manifest.CreatedAt.Format(time.RFC3339))
	if keepData {
		data = fmt.Sprintf("keep the databases, because an earlier run of this rollback restored them at %s", prior.step(stepRestore).At.Format(time.RFC3339))
	}
	_, _ = fmt.Fprintf(k.stdout, "rollback of release %s: stop the workloads, %s, roll helm back to revision %d (chart %s), start the workloads\n",
		k.release, data, revision.Revision, revision.Chart)
	added.print(k.stdout)
	previewStuckPods(ctx, k, k.stdout)
	_, _ = fmt.Fprintln(k.stdout, databaseTarget(k, values))
	if server := values.runtimeServer(); server != "" {
		_, _ = fmt.Fprintf(k.stdout, "note: %s\n", runtimeServerNote(server))
	}
	if !o.apply {
		if err := previewStoppedJobs(ctx, k, values); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(k.stdout, "dry run: nothing changed")
		return k.printConfirmation(ctx, k.stdout)
	}
	if !keepData {
		if err := checkBackupTracksLicense(ctx, k, values, o.backupDir, manifest.Databases); err != nil {
			return err
		}
	}
	warning := fmt.Sprintf("Rollback replaces the databases of release %s with the backup of %s: the data written since the backup is lost",
		k.release, manifest.CreatedAt.Format(time.RFC3339))
	if keepData {
		warning = fmt.Sprintf("Rollback stops release %s, rolls its chart back and starts it again. It keeps the data", k.release)
	}
	if !o.confirmed {
		if err := confirmDestructive(ctx, k, in, o.yes, o.confirmRelease, warning); err != nil {
			return err
		}
	}

	holder := newHolder()
	if _, err := acquireLease(ctx, k, holder, operationRollback, time.Now(), prior.endedHolder()); err != nil {
		return err
	}
	installedNow, _ := installedVersion(ctx, k)
	j := &journal{Operation: operationRollback, Holder: holder, From: rollbackFrom(prior, manifest, revision, installedNow), To: manifest.ChartVersion, BackupDir: o.backupDir, BackupSHA256: sum, TargetRevision: revision.Revision,
		AfterUpgrade: prior.continues(operationUpgrade) || (prior.continues(operationRollback) && prior.AfterUpgrade),
		State:        journalRunning, StartedAt: time.Now().UTC()}
	if prior.continues(operationRollback) {
		j.Earlier, j.LoadStarted, j.Removed, j.Left = prior.changedSteps(), prior.halfRestored(), prior.Removed, prior.Left
	}
	j.Removed = union(j.Removed, added.removed())
	j.Left = union(j.Left, added.kept())
	if keepData {
		for _, step := range prior.Steps {
			if step.State == stepDone && (step.Name == stepRestore || step.Name == stepRollback) {
				j.Steps = append(j.Steps, step)
			}
		}
	}
	if err := j.open(ctx, k, prior, time.Now()); err != nil {
		return err
	}

	sig := catchSignals(ctx, k.stderr, operationRollback)
	defer sig.stop()
	cleanup := sig.cleanup
	err = runHeld(sig, k, holder, operationRollback, func(ctx context.Context) error {
		return rollbackSteps(ctx, cleanup, k, j, values, manifest, revision, added, o)
	})
	switch {
	case errors.Is(err, ErrLeaseLost):
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	case err != nil && j.failedStep() == stepQuiesce && len(j.changes()) == 0:
		j.Error = err.Error()
		if resumeErr := resumeWorkloads(cleanup, k, cleanupTimeout(o.timeout)); resumeErr != nil {
			j.State = journalFailed
			return j.fail(cleanup, k, time.Now(), errors.Join(err, fmt.Errorf("start the workloads again: %w", resumeErr)),
				fmt.Sprintf("release %s may be partly stopped and keeps the maintenance lock", k.release), "run "+j.continueCommand()+" ("+repeatAsks+")",
				", or start the workloads with "+startAndUnlock)
		}
		j.State = journalAborted
		return errors.Join(fmt.Errorf("%w; nothing was restored and release %s runs as before", err, k.release), j.save(cleanup, k, time.Now()), freeLock(cleanup, k, holder, operationRollback))
	case err != nil && j.failedStep() == stepQuiesce:
		j.State, j.Error = journalFailed, err.Error()
		if errors.Is(err, ErrInterrupted) {
			j.State = journalInterrupted
		}
		return j.fail(cleanup, k, time.Now(), err, fmt.Sprintf("the rollback of release %s did not finish: %s. The workloads that this rollback stopped stay stopped and the release keeps the maintenance lock", k.release, strings.Join(j.changes(), ", ")),
			fmt.Sprintf("fix the cause, then continue the rollback with %s (%s)", j.continueCommand(), repeatAsks), "")
	case err != nil:
		j.State, j.Error = journalFailed, err.Error()
		if errors.Is(err, ErrInterrupted) {
			j.State = journalInterrupted
		}
		return j.fail(cleanup, k, time.Now(), err, "the release keeps the maintenance lock", "fix the cause and run "+j.continueCommand()+" ("+repeatAsks+")"+j.repeatNote(), "")
	}
	if err := j.complete(cleanup, k, time.Now()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s rolled back to revision %d with the data of %s\n", k.release, revision.Revision, o.backupDir)
	if len(j.Left) > 0 {
		_, _ = fmt.Fprintf(k.stdout, "note: the interrupted upgrade made these objects, and the CLI did not delete them: %s. Look which of them still exist, and delete those that you do not need\n", strings.Join(j.Left, ", "))
	}
	return nil
}

// rollbackFrom returns the version that a rollback to revision takes the
// release away from: the chart of the last helm revision. When helm made none
// after revision, or an earlier run of the same rollback already made it, the
// journal prior has the version. The facts of the cluster, which give
// installedNow, can still name the version before an upgrade that stopped early.
func rollbackFrom(prior *journal, manifest backupManifest, revision helmRevision, installedNow string) string {
	switch {
	case prior.continues(operationRollback) && prior.TargetRevision == revision.Revision && prior.From != prior.To:
		return firstNonEmpty(prior.From, installedNow)
	case revision.current && prior.continues(operationUpgrade):
		return firstNonEmpty(prior.To, prior.ChartVersion, installedNow)
	case revision.current || manifest.ChartVersion == "":
		return installedNow
	}
	return strings.TrimPrefix(revision.lastChart, strings.TrimSuffix(revision.Chart, manifest.ChartVersion))
}

// changes tells what changed the release before this run of a rollback
// stopped its workloads: the failed upgrade before the rollback, the load of
// the databases that an earlier run of the rollback started, and the steps that
// it finished. It is empty when
// nothing changed.
func (j *journal) changes() []string {
	var changes []string
	if j.AfterUpgrade {
		changes = append(changes, "the failed upgrade before it changed the release or its databases")
	}
	if j.halfRestored() {
		changes = append(changes, "an earlier run stopped while it loaded the databases, so some can hold the backup and others the data from before")
	}
	for _, step := range j.changedSteps() {
		switch step.Name {
		case stepRestore:
			changes = append(changes, "an earlier run restored the databases at "+step.At.Format(time.RFC3339))
		case stepRollback:
			changes = append(changes, fmt.Sprintf("an earlier run rolled helm back to revision %d", j.TargetRevision))
		}
	}
	return changes
}

// changedSteps returns the restore and rollback steps that this run or an
// earlier run of the rollback finished, one record of each.
func (j *journal) changedSteps() []journalStep {
	var steps []journalStep
	for _, name := range []string{stepRestore, stepRollback} {
		step := j.step(name)
		if step.State != stepDone {
			i := slices.IndexFunc(j.Earlier, func(s journalStep) bool { return s.Name == name })
			if i < 0 {
				continue
			}
			step = j.Earlier[i]
		}
		steps = append(steps, step)
	}
	return steps
}

// rollbackSteps runs the steps of a rollback on ctx and writes the journal
// on cleanup, which a signal does not cancel. A rollback that runs again
// after a failure skips the restore and the helm rollback that an earlier
// run of the same backup finished: it stops the workloads again, but it
// does not replace the data that they wrote since. When the upgrade ran the
// migrations and helm made no revision, their Job is not of a revision, so helm
// would keep it and the next upgrade would not migrate the restored databases.
func rollbackSteps(ctx, cleanup context.Context, k *kube, j *journal, values *chartValues, manifest backupManifest, revision helmRevision, added newObjects, o rollbackOptions) error {
	startTimeout := o.timeout
	if revision.Status == "failed" && !o.timeoutGiven {
		startTimeout = cleanupTimeout(o.timeout)
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: helm recorded revision %d as failed, so its workloads may never become ready: the rollback waits at most %s for them. --timeout sets another limit\n", revision.Revision, startTimeout)
	}
	steps := []struct {
		name string
		run  func() error
	}{
		{stepQuiesce, func() error {
			if err := stopWriters(ctx, k, values, o.timeout); err != nil {
				return err
			}
			return checkNoForeignSessions(ctx, k, values)
		}},
		{stepRestore, func() error {
			j.LoadStarted = true
			if err := j.save(cleanup, k, time.Now()); err != nil {
				return err
			}
			if err := restoreDatabases(ctx, k, values, o.backupDir, manifest.Databases); err != nil {
				return err
			}
			return resetRuntimeState(ctx, k, values)
		}},
		{stepRollback, func() error {
			if revision.current {
				if err := deleteMigrations(ctx, k, o.timeout); err != nil {
					return err
				}
			}
			if err := reopenBackfill(ctx, k); err != nil {
				return err
			}
			if err := waitTemporalStarted(ctx, k, values, o.timeout); err != nil {
				return err
			}
			if err := joinLicenseSecretFor(ctx, k, revision.Revision); err != nil {
				return err
			}
			if err := added.delete(ctx, k, o.timeout); err != nil {
				return err
			}
			return helmRollback(ctx, k, startTimeout, revision.Revision)
		}},
		{stepResume, func() error { return resumeWorkloads(ctx, k, startTimeout) }},
	}
	for _, step := range steps {
		if err := runStep(cleanup, k, j, step.name, step.run); err != nil {
			return err
		}
	}
	return nil
}

// union returns the names of a, then those of b that a does not have.
func union(a, b []string) []string {
	names := slices.Clone(a)
	for _, name := range b {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}
