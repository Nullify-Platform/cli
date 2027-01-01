package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// windowOptions are the flags of maintenance on.
type windowOptions struct {
	// temporal also stops the bundled Temporal.
	temporal bool
	// stopImport and stopWork accept that the window stops the first
	// vulnerability data import, and running scans and tasks.
	stopImport, stopWork bool
	// syncOff is the word of the operator that no GitOps tool syncs the release.
	syncOff bool
}

// maintenanceOn takes the maintenance Lease and stops everything of the
// release that writes to the databases, for work that needs the release
// stopped. The journal then stays in the state held, with the Lease, until
// maintenanceOff. A stop that fails partway puts the workloads back. With
// temporal, it stops the bundled Temporal too, for work that replaces the
// databases. After a failed upgrade, it stops everything and keeps the journal
// of the upgrade. It refuses while the first vulnerability data import runs,
// unless stopImport is true.
func maintenanceOn(ctx context.Context, k *kube, timeout string, o windowOptions) error {
	if err := refuseGitOpsRecovery(ctx, k, recoverMaintenance, o.syncOff); err != nil {
		return err
	}
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	if err := refuseLostKeys(ctx, k, values); err != nil {
		return err
	}
	failed, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	if failed.continues(operationUpgrade) {
		return stopFailedUpgrade(ctx, k, values, failed, timeout)
	}
	if o.temporal && failed != nil && failed.Operation == operationMaintenance && failed.State == journalHeld {
		return stopMaintenanceTemporal(ctx, k, values, failed, timeout)
	}
	if err := refuseUnfinished(ctx, k); err != nil {
		return err
	}
	if !o.stopImport {
		if err := refuseRunningImport(ctx, k); err != nil {
			return err
		}
	}
	if !o.stopWork {
		if err := refuseRunningWork(ctx, k, values); err != nil {
			return err
		}
	}

	sig := catchSignals(ctx, k.stderr, operationMaintenance)
	defer sig.stop()
	cleanup := sig.cleanup
	j, err := openWindow(cleanup, k, operationMaintenance)
	if err != nil {
		return err
	}
	holder := j.Holder
	err = runHeld(sig, k, holder, operationMaintenance, func(ctx context.Context) error {
		if o.temporal {
			return stopWorkloads(ctx, k, values, timeout, bundledTemporal(values, k.release), false)
		}
		return quiesce(ctx, k, values, timeout)
	})
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	}
	if err != nil {
		j.record(stepQuiesce, stepFailed, err.Error(), time.Now())
		j.Error = err.Error()
		if resumeErr := resumeWorkloads(cleanup, k, cleanupTimeout(timeout)); resumeErr != nil {
			j.State = journalHeld
			return errors.Join(err, lockKept{fmt.Errorf("start the workloads again: %w. Release %s may be partly stopped and keeps the maintenance lock: run %s", resumeErr, k.release, startAndUnlock)},
				j.save(cleanup, k, time.Now()))
		}
		j.State = journalAborted
		return errors.Join(fmt.Errorf("%w; release %s did not enter maintenance mode and runs as before", err, k.release), j.save(cleanup, k, time.Now()), freeLock(cleanup, k, holder, j.Operation))
	}
	j.record(stepQuiesce, stepDone, "", time.Now())
	j.State = journalHeld
	if err := j.save(cleanup, k, time.Now()); err != nil {
		return lockKept{fmt.Errorf("%w. The workloads of release %s are stopped: %s starts them", err, k.release, startAndUnlock)}
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s is in maintenance mode: the workloads are stopped and the CronJobs suspended. nullify selfhosted maintenance off --apply starts them\n", k.release)
	printMaintenanceTemporalNote(k.stdout, values, o.temporal)
	return nil
}

func printMaintenanceTemporalNote(out io.Writer, values *chartValues, stopTemporal bool) {
	if values == nil {
		return
	}
	switch {
	case values.temporalBundled() && !stopTemporal:
		_, _ = fmt.Fprintln(out, "Bundled Temporal is still running. To stop it too (for example before restoring a database snapshot), run nullify selfhosted maintenance on --stop-temporal --apply")
	case values.temporalBundled() && stopTemporal:
		_, _ = fmt.Fprintln(out, "Bundled Temporal is stopped too.")
	default:
		_, _ = fmt.Fprintln(out, "External Temporal is not managed by this release and may still be running: stop it separately before restoring a snapshot that holds its databases.")
	}
}

// stopMaintenanceTemporal upgrades an already-open maintenance window by
// stopping bundled Temporal and any remaining workloads while keeping the
// maintenance window open.
func stopMaintenanceTemporal(ctx context.Context, k *kube, values *chartValues, j *journal, timeout string) error {
	holder := newHolder()
	prior := *j
	j.Holder = holder
	j.State = journalRunning
	if err := beginOperation(ctx, k, j, &prior, prior.Holder); err != nil {
		return err
	}

	sig := catchSignals(ctx, k.stderr, operationMaintenance)
	defer sig.stop()
	cleanup := sig.cleanup
	err := runHeld(sig, k, holder, operationMaintenance, func(ctx context.Context) error {
		return stopWorkloads(ctx, k, values, timeout, bundledTemporal(values, k.release), false)
	})
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w; this run stopped and changes nothing more: nullify selfhosted maintenance status shows who holds the lock", err)
	}
	j.State = journalHeld
	if err != nil {
		j.Error = err.Error()
		return errors.Join(fmt.Errorf("stop Temporal in maintenance window: %w", err), j.save(cleanup, k, time.Now()))
	}
	j.Error = ""
	if err := j.save(cleanup, k, time.Now()); err != nil {
		return lockKept{fmt.Errorf("%w. The workloads and bundled Temporal of release %s are stopped: %s starts them", err, k.release, startAndUnlock)}
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s remains in maintenance mode: all workloads and CronJobs are stopped. nullify selfhosted maintenance off --apply starts them\n", k.release)
	printMaintenanceTemporalNote(k.stdout, values, true)
	return nil
}

// openWindow takes the maintenance Lease for an operation that stops the
// workloads, and writes its journal before the first change.
func openWindow(ctx context.Context, k *kube, operation string) (*journal, error) {
	j := &journal{Operation: operation, Holder: newHolder(), State: journalRunning, StartedAt: time.Now().UTC()}
	if err := beginOperation(ctx, k, j, nil, ""); err != nil {
		return nil, err
	}
	return j, nil
}

// stopFailedUpgrade stops the workloads and the bundled Temporal of a release
// whose upgrade failed, before the provider snapshot of its databases goes
// back: they would write to the restored databases. The journal stays the one
// of the upgrade, so a resume, a rollback and maintenance off --force work as
// before.
func stopFailedUpgrade(ctx context.Context, k *kube, values *chartValues, j *journal, timeout string) error {
	holder := newHolder()
	prior := *j
	j.Holder = holder
	if err := beginOperation(ctx, k, j, &prior, prior.endedHolder()); err != nil {
		return err
	}

	sig := catchSignals(ctx, k.stderr, operationUpgrade)
	defer sig.stop()
	err := runHeld(sig, k, holder, operationUpgrade, func(ctx context.Context) error {
		return stopWorkloads(ctx, k, values, timeout, bundledTemporal(values, k.release), false)
	})
	if errors.Is(err, ErrLeaseLost) {
		return fmt.Errorf("%w. Another run can change release %s now, so this one stopped. When that run ended, check nullify selfhosted maintenance status before restoring a snapshot", err, k.release)
	}
	if err != nil {
		return fmt.Errorf("stop the workloads of the failed upgrade: %w. Some can still run: run nullify selfhosted maintenance on --apply again before you restore a snapshot", err)
	}

	_, _ = fmt.Fprintf(k.stdout, "the workloads of the failed upgrade of release %s are stopped. Now continue the upgrade with %s%s\n", k.release, j.resumeCommand("upgrade")+resumeAsks, j.revertHint(k)+j.giveUpHint())
	if !values.temporalBundled() {
		_, _ = fmt.Fprintln(k.stdout, "Your own Temporal server still runs: stop it before you restore a snapshot that holds its databases")
	}
	return nil
}

// checkMaintenanceOff refuses what maintenance off refuses, for its preview and
// before its first change: without force, a run that is in progress and an
// unfinished upgrade, rollback or restore, which it would end. With force, it
// refuses to start a release that cannot use its databases, and warns about what
// the change ends. It returns the journal, or nil.
func checkMaintenanceOff(ctx context.Context, k *kube, force bool) (*journal, error) {
	j, err := readJournal(ctx, k)
	if err != nil {
		return nil, err
	}
	lease, err := readLease(ctx, k)
	if err != nil {
		return nil, err
	}
	if err := j.checkKeysFitData(); err != nil {
		return nil, err
	}

	held := lease != nil && !lease.expired(time.Now()) && (!j.ended() || j.Holder != lease.Spec.HolderIdentity)
	if force {
		if err := checkMigratedRelease(ctx, k, j); err != nil {
			return nil, err
		}
		if err := checkRestoreJobEnded(ctx, k, j); err != nil {
			return nil, err
		}
		if held {
			_, _ = fmt.Fprintf(k.stderr, "WARNING: %s, and renewed the lock at %s. maintenance off --force takes the lock: use it only when that run no longer runs\n",
				lease.describe(), lease.renewed().Format(time.RFC3339))
		}
		if j.unfinished() && j.halfRestoredNote() != "" {
			_, _ = fmt.Fprintf(k.stderr, "WARNING: this starts the workloads%s\n", j.halfRestoredNote())
		}
		return j, nil
	}

	switch {
	case j != nil && j.State == journalRunning:
		return nil, fmt.Errorf("%w: the %s of release %s is running in %s; %s", ErrMaintenanceLocked, j.Operation, k.release, j.Holder, j.nextStep(k))
	case j.unfinished() && j.Operation != operationMaintenance && j.Operation != operationBackup:
		return nil, fmt.Errorf("%w: maintenance off would end the %s of release %s, which is %s: %s", ErrUnfinishedJournal, j.Operation, k.release, j.State, j.nextStep(k))
	case held:
		return nil, lockedError(ctx, k, lease)
	}
	return j, nil
}

// checkRestoreJobEnded fails while the restore Job of the unfinished journal
// loads the databases: the Job goes on when the CLI ends, and workloads that
// start now would write to databases that it replaces.
func checkRestoreJobEnded(ctx context.Context, k *kube, j *journal) error {
	if !j.unfinished() || j.Operation != operationRestore && j.Operation != operationRollback {
		return nil
	}
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=restore"); err != nil {
		return fmt.Errorf("list the restore Jobs: %w", err)
	}
	i := slices.IndexFunc(jobs.Items, func(job job) bool { return !job.finished() && job.Metadata.DeletionTimestamp == "" })
	if i < 0 {
		return nil
	}
	ended := *j
	ended.State = journalFailed
	return fmt.Errorf("%w: Job %s of the %s still loads the databases of release %s. Nothing changed. Wait until the Job ends, or run %s, which waits for it and finishes the %s",
		ErrUnfinishedJournal, jobs.Items[i].Metadata.Name, j.Operation, k.release, ended.continueCommand(), j.Operation)
}

// checkMigratedRelease fails when the start of the workloads would start the
// release from before an unfinished upgrade on databases that migrate up changed
// for the new one. It warns when helm does not show which release would start.
func checkMigratedRelease(ctx context.Context, k *kube, j *journal) error {
	if !j.unfinished() || !j.migrateUpRan() {
		return nil
	}
	installed, err := k.releaseInstalled(ctx)
	if err != nil || !installed {
		return err
	}
	state, _, err := readHelmState(ctx, k)
	if err != nil {
		return fmt.Errorf("%w. migrate up ran for the unfinished upgrade, so the workloads start only when helm tells the revision of the release", err)
	}

	target := firstNonEmpty(j.To, j.ChartVersion, "the target")
	if state.Version == j.FromRevision && (j.FromDeployed == "" || state.Info.LastDeployed == j.FromDeployed) {
		return fmt.Errorf("%w: migrate up started for the upgrade of release %s to %s, and the release still is the earlier one, which cannot use the new schema: %s",
			ErrUnfinishedJournal, k.release, target, j.nextStep(k))
	}
	if j.FromRevision == 0 || state.Info.Status != "deployed" {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: this starts the workloads. migrate up started for the upgrade to %s, and helm does not show that the release changed after that: the earlier release cannot use the new schema\n", target)
	}
	return nil
}

// maintenanceOff starts the stopped workloads, resumes the CronJobs, closes
// the journal and frees the Lease. It takes the Lease first; with force,
// whoever holds it.
func maintenanceOff(ctx context.Context, k *kube, timeout string, force bool) error {
	j, err := checkMaintenanceOff(ctx, k, force)
	if err != nil {
		return err
	}

	holder := newHolder()
	ended := j.endedHolder()
	if force {
		ended = anyHolder
	}
	prior := j
	if j == nil || !j.unfinished() && j.State != journalAborted {
		j = &journal{Operation: operationMaintenance, StartedAt: time.Now().UTC()}
	}
	opened := *j
	opened.Holder, opened.State = holder, journalRunning
	if err := beginOperation(ctx, k, &opened, prior, ended); err != nil {
		return err
	}
	if state := j.step(stepUpgrade).State; j.Operation == operationUpgrade && (state == stepFailed || state == stepStarted) {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade to %s stopped in helm upgrade; the workloads start on the chart of the current revision\n", firstNonEmpty(j.To, j.ChartVersion, "the target"))
	}
	previous := j.State
	j = &opened

	sig := catchSignals(ctx, k.stderr, j.Operation)
	defer sig.stop()
	cleanup := sig.cleanup
	err = runHeld(sig, k, holder, j.Operation, func(ctx context.Context) error {
		if err := putBackSecrets(ctx, k, j); err != nil {
			return err
		}
		return resumeWorkloads(ctx, k, timeout)
	})
	if errors.Is(err, ErrLeaseLost) {
		return err
	}
	if err != nil {
		j.State, j.Error = previous, err.Error()
		if previous == journalAborted || previous == "" {
			j.State = journalHeld
		}
		return errors.Join(lockKept{fmt.Errorf("%w; the release keeps the maintenance lock: run %s", err, startAndUnlock)}, j.save(cleanup, k, time.Now()))
	}
	j.State = endedByMaintenanceOff(j.Operation, previous)
	if j.State == journalForced {
		j.Error = "ended by nullify selfhosted maintenance off --force; the workloads run on the current helm revision"
	}
	j.record(stepResume, stepDone, "", time.Now())
	if err := j.save(cleanup, k, time.Now()); err != nil {
		return lockKept{fmt.Errorf("%w. The workloads of release %s run, but it keeps the maintenance lock: run %s", err, k.release, startAndUnlock)}
	}
	outcome := stoppedByMode(cleanup, k)
	if err := freeLock(cleanup, k, holder, j.Operation); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s left maintenance mode\n", k.release)
	return outcome
}

// stoppedByMode returns the outcome of maintenance off for a release whose values
// still stop the workloads. The lock is free, because the command that changes the
// values needs it.
func stoppedByMode(ctx context.Context, k *kube) error {
	values, _, err := installedValues(ctx, k)
	if err != nil || values.Advanced.Maintenance.Mode != maintenanceStopped {
		return nil //nolint:nilerr // the workloads started, and health reports values that cannot be read
	}
	return &outcomeError{code: ExitNeedsAction, err: fmt.Errorf("the workloads of release %s stay stopped, because its values have %s: %s. Start them with %s", k.release, maintenanceModeValue, maintenanceStopped, leaveMode)}
}

// endedByMaintenanceOff returns the journal state after maintenance off
// started the workloads. Only a maintenance window is done. Another
// operation did not finish: an aborted one stays aborted, a backup is aborted,
// because it changed no data, and one that maintenance off --force ended is
// forced.
func endedByMaintenanceOff(operation, previous string) string {
	switch {
	case operation == operationMaintenance:
		return journalDone
	case previous == journalAborted || operation == operationBackup:
		return journalAborted
	}
	return journalForced
}

// maintenanceState is the maintenance Lease and the journal of a release.
type maintenanceState struct {
	Lock    string            `json:"lock"`
	Lease   *maintenanceLease `json:"lease,omitempty"`
	Expires *time.Time        `json:"expires,omitempty"`
	Journal *journal          `json:"journal,omitempty"`
	// Mode is advanced.maintenance.mode of the values. It is empty for a release
	// that serves, and when the values cannot be read.
	Mode string `json:"mode,omitempty"`
}

// readMaintenanceState reads the Lease and the journal of the release.
func readMaintenanceState(ctx context.Context, k *kube) (maintenanceState, error) {
	lease, err := readLease(ctx, k)
	if err != nil {
		return maintenanceState{}, err
	}
	state := maintenanceState{Lock: "free", Lease: lease}
	if lease != nil {
		expires := lease.renewed().Add(time.Duration(lease.Spec.LeaseDurationSeconds) * time.Second).UTC()
		state.Lock, state.Expires = "held", &expires
		if lease.expired(time.Now()) {
			state.Lock = "expired"
		}
	}
	if values, _, err := installedValues(ctx, k); err == nil {
		state.Mode = values.Advanced.Maintenance.Mode
	}
	state.Journal, err = readJournal(ctx, k)
	return state, err
}

// print writes the state as text.
func (s maintenanceState) print(out io.Writer) {
	if s.Mode != "" {
		_, _ = fmt.Fprintf(out, "mode: %s (%s)\n", s.Mode, maintenanceModeValue)
	}
	switch s.Lock {
	case "free":
		_, _ = fmt.Fprintln(out, "lock: free")
	case "expired":
		_, _ = fmt.Fprintf(out, "lock: expired; %s (last renewed %s)\n", s.Lease.describe(), s.Lease.Spec.RenewTime)
	default:
		_, _ = fmt.Fprintf(out, "lock: held; %s (expires %s)\n", s.Lease.describe(), s.Expires.Format(time.RFC3339))
	}
	if s.Journal == nil {
		_, _ = fmt.Fprintln(out, "journal: none")
		return
	}
	_, _ = fmt.Fprint(out, "journal: ")
	s.Journal.print(out)
}

// checkMaintenance reports an operation that stopped partway, an open
// maintenance window and a lock that no run holds.
func checkMaintenance(ctx context.Context, k *kube, r *report) {
	reportMaintenance(ctx, k, r)
}

func reportMaintenance(ctx context.Context, k *kube, r *report) (maintenanceState, checkResult) {
	state, err := readMaintenanceState(ctx, k)
	result := checkResult{check: maintenanceCheck, status: statusFail}
	if err != nil {
		result.detail = err.Error()
	} else {
		result = state.judge(ctx, k)
	}
	r.add(result)
	return state, result
}

// checkLastUpgrade is checkMaintenance, and it warns when the last upgrade
// stopped before it changed the release. The release is usually healthy then, so no
// other check tells why it still has the earlier version. An interrupted
// upgrade, or one that helm made since then, needs no warning.
func checkLastUpgrade(ctx context.Context, k *kube, r *report) {
	state, maintenance := reportMaintenance(ctx, k, r)
	j := state.Journal
	if j == nil || j.Operation != operationUpgrade || j.State != journalAborted || j.Error == "" || strings.Contains(j.Error, ErrInterrupted.Error()) {
		return
	}
	if revision, err := currentRevision(ctx, k); err == nil && j.FromRevision != 0 && revision != j.FromRevision {
		return
	}
	unchanged := ""
	if maintenance.status == statusPass {
		unchanged = ", and the release runs as before"
	}
	target := firstNonEmpty(j.To, j.ChartVersion, "the new chart")
	r.add(checkResult{check: "last upgrade", status: statusWarn,
		detail: fmt.Sprintf("the upgrade to %s of %s stopped at step %s%s: %s", target, j.UpdatedAt.Format(time.RFC3339), firstNonEmpty(j.failedStep(), "unknown"), unchanged, truncate(cell(j.Error), 600)),
		fix:    "remove the cause, then run the upgrade again, without --resume"})
}

// judge is result, but a run that holds the lock is a failure while CronJobs of
// the release are suspended, or when the run is silent: health cannot see
// whether that run still lives, and without it nothing starts them again. The
// status that the run itself prints does not fail for this.
func (s maintenanceState) judge(ctx context.Context, k *kube) checkResult {
	result := s.result(k)
	if result.status == statusPass {
		result = s.modeResult(result)
	}
	if s.Lease == nil && s.closedEarly() {
		return stoppedByEndedRun(ctx, k, s.Journal, result)
	}
	if !s.running() || ctx.Value(runKey{}) == s.Lease.Spec.HolderIdentity {
		return result
	}
	if s.Lease.silent(time.Now()) {
		result.status = statusFail
		result.detail += "; it missed three renewals, so it probably no longer runs"
	}

	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjob", "--selector", releaseSelector(k.release)); err != nil {
		result.status = statusFail
		result.detail += "; the CronJobs cannot be read: " + err.Error()
		return result
	}
	var suspended []string
	for _, item := range list.Items {
		if item.Spec.Suspend && item.Metadata.Annotations[suspendAnnotation] != "" {
			suspended = append(suspended, item.Metadata.Name)
		}
	}
	if len(suspended) > 0 {
		result.status = statusFail
		result.detail += "; the CronJobs " + strings.Join(suspended, ", ") + " are suspended until it ends"
	}
	return result
}

// modeResult warns about a release that does not serve because of its values, or
// returns open.
func (s maintenanceState) modeResult(open checkResult) checkResult {
	warn := checkResult{check: maintenanceCheck, status: statusWarn}
	switch s.Mode {
	case maintenanceStopped:
		warn.detail = "the values stop the workloads and the CronJobs (" + maintenanceModeValue + ": " + maintenanceStopped + ")"
		warn.fix = leaveMode + " starts them"
	case maintenanceRehearsal:
		warn.detail = "the release is a rehearsal copy: it reads the restored data and changes nothing (" + maintenanceModeValue + ": " + maintenanceRehearsal + ")"
		warn.fix = "delete the copy after the rehearsal with nullify selfhosted uninstall --purge"
	default:
		return open
	}
	return warn
}

// closedEarly reports a run that closed its journal, because nothing is left to
// continue. It starts the workloads after that, so a kill can leave them stopped.
func (s maintenanceState) closedEarly() bool {
	return s.Journal != nil && s.Journal.State == journalAborted && (s.Lease == nil || s.Journal.Holder == s.Lease.Spec.HolderIdentity)
}

// stoppedByEndedRun returns result, or a failure when the workloads or the
// CronJobs that the run of j stopped did not start again.
func stoppedByEndedRun(ctx context.Context, k *kube, j *journal, result checkResult) checkResult {
	stopped, err := hasStoppedDeployments(ctx, k)
	if err == nil && !stopped {
		stopped, err = hasStoppedStatefulSets(ctx, k)
	}
	if err == nil && !stopped {
		stopped, err = hasSuspendedCronJobs(ctx, k)
	}
	if err != nil {
		return checkResult{check: maintenanceCheck, status: statusFail, detail: err.Error(), fix: "nullify selfhosted maintenance status when the cluster answers again"}
	}
	if !stopped {
		return result
	}
	return checkResult{check: maintenanceCheck, status: statusFail,
		detail: fmt.Sprintf("the %s of %s ended before it started all workloads and CronJobs again", j.Operation, j.Holder), fix: startAndUnlock}
}

const maintenanceCheck = "maintenance"

// running reports a run that renews its Lease.
func (s maintenanceState) running() bool {
	return s.Lock == "held" && (!s.Journal.ended() || s.Journal.Holder != s.Lease.Spec.HolderIdentity)
}

// endCommand returns the command that comes next for an operation whose run
// ended: it starts the workloads, continues the operation, or marks a run that
// stopped without a record failed. For a run that still renews its Lease, it is
// the command that shows its steps.
func (s maintenanceState) endCommand() string {
	if s.running() && !s.Lease.silent(time.Now()) {
		return "nullify selfhosted maintenance status"
	}
	if s.closedEarly() {
		return startAndUnlock
	}
	if s.Lease != nil && (s.running() || !s.Journal.unfinished()) {
		return endDeadRun(s.Lease.operation())
	}
	if s.Journal != nil && s.Journal.State == journalRunning {
		return endDeadRun(s.Journal.Operation)
	}
	return s.Journal.continueCommand()
}

// result judges the Lease and the journal. A run that renews its Lease is
// only a warning, because the release is as that run needs it.
func (s maintenanceState) result(k *kube) checkResult {
	j := s.Journal
	warn := checkResult{check: maintenanceCheck, status: statusWarn}
	switch {
	case s.running():
		warn.detail = fmt.Sprintf("a run is in progress: %s; it renewed the lock at %s and does so every %s", s.Lease.describe(), s.Lease.renewed().Format(time.RFC3339), leaseHeartbeat)
		warn.fix = "wait for it if it still runs; nullify selfhosted maintenance status shows its steps. " + deadRunHint(s.Lease.operation())
		return warn
	case j != nil && j.State == journalHeld && j.Operation == operationMaintenance:
		warn.detail = "the maintenance window of " + j.Holder + " is open: the workloads are stopped and the CronJobs are suspended"
		warn.fix = "nullify selfhosted maintenance off --apply"
		return warn
	case j.unfinished():
		detail := fmt.Sprintf("the %s of %s did not finish (%s)", j.Operation, j.Holder, j.State)
		if step := j.failedStep(); step != "" {
			detail += " and stopped at step " + step
		}
		fix := j.nextStep(k)
		if j.State == journalRunning {
			stopped := *j
			stopped.State, stopped.Killed = journalFailed, true
			fix = "that run ended without a word: "
			if s.endCommand() != startAndUnlock {
				fix += "mark it failed with " + s.endCommand() + " (the preview prints how to confirm it), then "
			}
			fix += stopped.nextStep(k)
		}
		return checkResult{check: maintenanceCheck, status: statusFail, detail: detail, fix: fix}
	case s.Lease != nil:
		warn.detail = "the maintenance lock belongs to a run that ended: " + s.Lease.describe()
		warn.fix = s.endCommand()
		return warn
	}
	return checkResult{check: maintenanceCheck, status: statusPass, detail: "no maintenance operation is open"}
}

// afterUnlock tells how to continue after maintenance unlock removed the lock of
// a run. It is empty for a run that finished. An uninstall records nothing in
// the journal when it ends, so the state of the release tells what is left.
func (s maintenanceState) afterUnlock(ctx context.Context, k *kube) (string, error) {
	switch {
	case s.Journal.unfinished() && s.Lease != nil && s.Lease.operation() == operationUninstall:
		return fmt.Sprintf("run the same nullify selfhosted uninstall command again. Or, to keep the release, end the open %s: %s", s.Journal.Operation, s.Journal.nextStep(k)), nil
	case s.Journal.unfinished():
		return s.Journal.nextStep(k), nil
	case s.Lease != nil && s.Lease.operation() == operationUninstall:
		installed, err := k.releaseInstalled(ctx)
		if err != nil {
			return "", err
		}
		if !installed {
			return "the release is not installed any more. If the uninstall was with --purge, run the same command again to delete what is left", nil
		}
		return "run the same nullify selfhosted uninstall command again. Or, to keep the release, start its workloads with nullify selfhosted maintenance off --apply", nil
	case s.closedEarly():
		return "start the workloads, which can still be stopped, with " + startAndUnlock, nil
	case s.Lease == nil || s.Journal != nil && s.Journal.Holder == s.Lease.Spec.HolderIdentity:
		return "", nil
	}

	switch operation := s.Lease.operation(); operation {
	case operationMigrate:
		return "run nullify selfhosted migrate up --apply again with the same options", nil
	case operationRotate:
		return "run the same nullify selfhosted secrets rotate command again: until then, the workloads can have different values", nil
	case operationKeys:
		return "run the nullify selfhosted keys rotate command that the stopped run printed: it continues at the step that failed. Do not start at the first step again, because it adds another key version", nil
	case operationConfig:
		return "check the release with nullify selfhosted health, then run the same command again: it applies the values that the release does not have yet. When that command was an upgrade or a rollback, run " + applyLicenseCommand + " instead: only the licence settings were left. If that run changed Secret keys, make the application read them with " +
			k.kubectlHint("rollout restart deployment --selector "+releaseSelector(k.release)), nil
	case operationSecretsInit, operationLicenseRequest, operationGitHubRepair, operationBackfill, operationVulnData, operationDoctor, operationResetRuntime:
		return "run the same nullify selfhosted " + operation + " command again: it completes what that run did not", nil
	case operationUnlock, "":
		return "", nil
	default:
		return "the " + operation + " stopped before its first change: run it again", nil
	}
}

// unlockAgain tells how to continue when maintenance unlock stopped after it
// took the lock over. A lock that another run took since then stays.
func unlockAgain(err error) error {
	if errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrMaintenanceLocked) {
		return err
	}
	return fmt.Errorf("%w. The lock is not removed: run the same nullify selfhosted maintenance unlock command again", err)
}

// maintenanceUnlock deletes the Lease of the release whoever holds it, and
// marks a running journal as failed. The workloads stay as they are.
// Without apply it only prints the lock that it would remove. It takes the Lease
// over before it changes anything and deletes it last, so it never changes the
// journal or the Pods of a run that starts at the same time. The Lease keeps the
// operation of the run that ended, so an unlock that is cut off can run again.
// A configuration change has no journal that a later command continues, so the
// unlock marks the revision failed that its helm command left pending. It leaves
// a revision that this run did not make, such as one of a helm command by hand.
func maintenanceUnlock(ctx context.Context, k *kube, in io.Reader, apply, yes bool, confirmRelease string) error {
	lease, err := readLease(ctx, k)
	if err != nil {
		return err
	}
	j, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	running := j != nil && j.State == journalRunning
	if lease == nil && !running {
		_, _ = fmt.Fprintf(k.stdout, "release %s has no maintenance lock\n", k.release)
		return nil
	}
	held := "a journal that says running, with no lock"
	if lease != nil {
		held = lease.describe()
	}
	var pending *pendingRevision
	if lease != nil && lease.operation() == operationConfig {
		installed, err := k.releaseInstalled(ctx)
		if err != nil {
			return err
		}
		if installed {
			if pending, err = readPendingRevision(ctx, k); err != nil {
				return err
			}
		}
	}
	if pending != nil && (pending.Info.Status == pendingInstall || !pending.madeBy(lease)) {
		pending = nil
	}
	if pending != nil {
		held += ". " + pending.describe(k) + ", and the unlock marks it failed. helm can outlive that run. " + findHelm + " Go on only when none runs"
	}
	if !apply {
		_, _ = fmt.Fprintf(k.stdout, "dry run: would remove the maintenance lock of release %s: %s\n", k.release, held)
		return k.printConfirmation(ctx, k.stdout)
	}
	if err := confirmDestructive(ctx, k, in, yes, confirmRelease, fmt.Sprintf("Remove the maintenance lock of release %s: %s. Do this only when that operation no longer runs",
		k.release, held)); err != nil {
		return err
	}

	next, err := maintenanceState{Lease: lease, Journal: j}.afterUnlock(ctx, k)
	if err != nil {
		return err
	}
	var record *helmRecord
	if pending != nil {
		if err := pending.checkHookJobs(ctx, k); err != nil {
			return err
		}
		record, err = readHelmRecord(ctx, k, pending.Version)
		if err != nil && !errors.Is(err, errHelmRecord) {
			return err
		}
		if err != nil {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: %s stays pending, because the unlock cannot change its record: %v\n", pending.describe(k), err)
			pending = nil
		}
	}
	holder, ended, operation := newHolder(), "", operationUnlock
	if lease != nil {
		ended = lease.Spec.HolderIdentity
		if next != "" {
			operation = lease.operation()
		}
	}
	if _, err := acquireLease(ctx, k, holder, operation, time.Now(), ended); err != nil {
		return err
	}
	if running {
		j.State, j.Killed, j.Error = journalFailed, true, "unlocked by "+operatorName()+" with nullify selfhosted maintenance unlock --force"
		if err := j.saveAs(ctx, k, holder, time.Now()); err != nil {
			return unlockAgain(err)
		}
		next = j.nextStep(k)
	}
	if lease == nil {
		deleteEndedToolboxes(ctx, k, holder)
	}
	if pending != nil {
		if err := pending.markFailed(ctx, k, record); err != nil {
			return unlockAgain(err)
		}
	}
	if err := releaseLease(ctx, k, holder); err != nil {
		return unlockAgain(err)
	}
	_, _ = fmt.Fprintf(k.stdout, "maintenance lock of release %s removed; the workloads stay as they are (nullify selfhosted maintenance status shows the journal)\n", k.release)
	if next != "" {
		_, _ = fmt.Fprintf(k.stdout, "next: %s\n", next)
	}
	return nil
}
