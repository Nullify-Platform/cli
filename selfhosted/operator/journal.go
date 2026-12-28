package operator

import (
	"bytes"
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

// journalKey is the key of the journal in the ConfigMap <release>-maintenance.
const journalKey = "journal.json"

// Journal states. In the state running, the holder of the journal runs it.
// In every other state, that run ended. held, failed and interrupted are
// unfinished: the lock stays and a later run continues or ends them.
// aborted, forced and done are finished: aborted stopped before it changed
// the release, or helm took the change back, and the workloads start again, so
// it cannot resume. It frees the lock when the workloads are ready. forced is an operation that maintenance off --force ended before
// it finished: the workloads run on the current helm revision.
const (
	journalRunning     = "running"
	journalHeld        = "held"
	journalFailed      = "failed"
	journalInterrupted = "interrupted"
	journalAborted     = "aborted"
	journalForced      = "forced"
	journalDone        = "done"
	stepDone           = "done"
	stepSkipped        = "skipped"
	stepFailed         = "failed"
	stepStarted        = "started"
)

// Operations that write a journal.
const (
	operationUpgrade     = "upgrade"
	operationRollback    = "rollback"
	operationMaintenance = "maintenance"
	operationRestore     = "restore"
	operationBackup      = "backup"
)

// Operations that hold the Lease without a journal.
const (
	operationMigrate   = "migrate"
	operationUninstall = "uninstall"
	operationUnlock    = "unlock"
	operationRotate    = "secrets rotate"
	operationKeys      = "keys rotate"
	operationConfig    = "configuration change"

	operationSecretsInit    = "secrets init"
	operationLicenseRequest = "license request"
	operationGitHubRepair   = "github repair"
	operationBackfill       = "migrate backfill"
	operationVulnData       = "vulndata import"
	operationDoctor         = "doctor"
	operationResetRuntime   = "migrate reset-runtime"
)

// journal records the inputs and the steps of an upgrade, a rollback or a
// maintenance window in the ConfigMap <release>-maintenance, so a CLI that
// stops can resume from the last step that finished.
type journal struct {
	Operation string `json:"operation"`
	// Holder is the holder identity of the run that wrote the journal last.
	Holder string `json:"holder"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	// Chart is the chart source of the target: the verified local archive of
	// a release, or the --chart value.
	Chart        string `json:"chart,omitempty"`
	ChartVersion string `json:"chartVersion,omitempty"`
	ChartSHA256  string `json:"chartSHA256,omitempty"`
	// ChartVerified is true when the chart is the archive of release To
	// that the CLI checked against the signed release.json.
	ChartVerified bool     `json:"chartVerified,omitempty"`
	Values        []string `json:"values,omitempty"`
	ValuesSHA256  []string `json:"valuesSHA256,omitempty"`
	Set           []string `json:"set,omitempty"`
	BackupDir     string   `json:"backupDir,omitempty"`
	// BackupInCluster is true when the backup of the upgrade is a run of the
	// backup CronJob, and BackupStamp names its folder. A rollback to such a
	// backup has the stamp too.
	BackupInCluster bool   `json:"backupInCluster,omitempty"`
	BackupStamp     string `json:"backupStamp,omitempty"`
	// BackupTooLate is true when the backup of the upgrade started after the
	// migrations, so it holds the new schema and cannot take the upgrade back.
	BackupTooLate bool `json:"backupTooLate,omitempty"`
	// MigrateUpAt is the time of the first migrate up of the upgrade.
	MigrateUpAt *time.Time `json:"migrateUpAt,omitempty"`
	// BackupSHA256 is the checksum of the checksums file of the backup that a
	// rollback or a restore reads. It names the backup wherever its folder is.
	BackupSHA256 string `json:"backupSHA256,omitempty"`
	// RepeatFlags are the flags that a repeat of a restore needs again beside
	// the backup, or that a resume of an upgrade needs to find the release again,
	// as commandLine prints them.
	RepeatFlags string `json:"repeatFlags,omitempty"`
	// AllowDowngrade and AllowDataStoreChange are the flags of the upgrade that
	// a resume keeps.
	AllowDowngrade       bool `json:"allowDowngrade,omitempty"`
	AllowDataStoreChange bool `json:"allowDataStoreChange,omitempty"`
	// MoveObjectStore is true when the upgrade copies the files of the object store
	// to another one.
	MoveObjectStore bool `json:"moveObjectStore,omitempty"`
	// TargetRevision is the helm revision that a rollback goes back to.
	TargetRevision int `json:"targetRevision,omitempty"`
	// Removed names the objects of the interrupted upgrade that a rollback
	// deletes.
	Removed []string `json:"removed,omitempty"`
	// Left names the objects of the interrupted upgrade that a rollback does not
	// delete.
	Left          []string `json:"left,omitempty"`
	Recipient     string   `json:"recipient,omitempty"`
	SkipDatabases bool     `json:"skipDatabases,omitempty"`
	NoBackup      bool     `json:"noBackup,omitempty"`
	SkipVerify    bool     `json:"skipVerify,omitempty"`
	// NoRollback is true when a failed upgrade must stay in maintenance mode.
	NoRollback bool `json:"noRollback,omitempty"`
	// IncludeVulnDatabase is true when the backup holds the vulnerability
	// database.
	IncludeVulnDatabase bool `json:"includeVulnDatabase,omitempty"`
	// FromRevision is the helm revision of the release before the upgrade.
	FromRevision int `json:"fromRevision,omitempty"`
	// FromDeployed is the time at which helm made FromRevision. A release that
	// somebody installed again can have the same revision, but not this time. A
	// journal has it only when its run also records stepUpgrade before helm
	// starts.
	FromDeployed string `json:"fromDeployed,omitempty"`
	// MigrationKey and TargetMigrationKey are the migration keys of the
	// installed and the target chart. When they are equal, the upgrade runs
	// no migration and a helm rollback is safe.
	MigrationKey       string `json:"migrationKey,omitempty"`
	TargetMigrationKey string `json:"targetMigrationKey,omitempty"`
	// KeepsSchema is true when the signed release.json of the target says that
	// the installed release can run on the data of the target.
	KeepsSchema bool `json:"keepsSchema,omitempty"`
	// SavedSecrets maps each Secret that a restore replaced to the Secret
	// with its data from before the restore.
	SavedSecrets map[string]string `json:"savedSecrets,omitempty"`
	// LoadStarted is true when a restore or a rollback started to load the
	// databases, so they can hold the backup in part and need its keys.
	LoadStarted bool `json:"loadStarted,omitempty"`
	// RestoreJob is the name and the uid of the Job that loads a scheduled backup,
	// as name/uid. It can still run after the CLI ended.
	RestoreJob string `json:"restoreJob,omitempty"`
	// Archive is set for a restore of a CloudNativePG cluster to a point in time.
	Archive *archiveRestore `json:"archive,omitempty"`
	// RolledBack tells how a failed upgrade was undone: backup (databases
	// and chart) or helm (chart only).
	RolledBack string `json:"rolledBack,omitempty"`
	// AfterUpgrade is true when a rollback continues a failed upgrade, which
	// changed the release or its databases. Such a rollback does not start
	// the workloads again when it cannot stop them.
	AfterUpgrade bool `json:"afterUpgrade,omitempty"`
	// Earlier holds the restore and rollback steps that earlier runs of a
	// rollback finished, also when this run restores the databases again.
	Earlier []journalStep `json:"earlier,omitempty"`
	State   string        `json:"state"`
	Error   string        `json:"error,omitempty"`
	// Killed is true when the run ended without a record of its end, so what it
	// changed is not known.
	Killed    bool          `json:"killed,omitempty"`
	Steps     []journalStep `json:"steps"`
	StartedAt time.Time     `json:"startedAt"`
	UpdatedAt time.Time     `json:"updatedAt"`
}

// journalStep is one finished step of a journal.
type journalStep struct {
	Name   string    `json:"name"`
	State  string    `json:"state"`
	At     time.Time `json:"at"`
	Detail string    `json:"detail,omitempty"`
}

// readJournal returns the journal of the release, or nil.
func readJournal(ctx context.Context, k *kube) (*journal, error) {
	out, err := k.kubectlIn(ctx, "get", "configmap", maintenanceName(k.release), "--ignore-not-found", "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("read the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, nil
	}
	var object manifestObject
	if err := json.Unmarshal(out, &object); err != nil {
		return nil, fmt.Errorf("decode ConfigMap %s: %w", maintenanceName(k.release), err)
	}
	raw := object.Data[journalKey]
	if raw == "" {
		return nil, nil
	}
	var j journal
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		return nil, fmt.Errorf("decode the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	return &j, nil
}

// ended reports a journal whose run ended. A nil journal has no run.
func (j *journal) ended() bool {
	return j != nil && j.State != journalRunning
}

// unfinished reports a journal of an operation that did not finish: a run
// is in progress, a maintenance window is open, or an operation waits for a
// resume, a rollback or maintenance off.
func (j *journal) unfinished() bool {
	return j != nil && (j.State == journalRunning || j.State == journalHeld || j.resumable())
}

// resumable reports a journal that --resume can continue.
func (j *journal) resumable() bool {
	return j != nil && (j.State == journalFailed || j.State == journalInterrupted)
}

// continues reports a resumable journal of one of the operations, which a
// new run of such an operation replaces.
func (j *journal) continues(operations ...string) bool {
	return j.resumable() && slices.Contains(operations, j.Operation)
}

// allowsRepair reports an open operation in which a command that repairs the
// release can run: a failed upgrade, whose cause it can remove, or a maintenance
// window. A failed restore or rollback can have half restored databases.
func (j *journal) allowsRepair() bool {
	return j.continues(operationUpgrade) || j.inWindow()
}

// inWindow reports an open maintenance window.
func (j *journal) inWindow() bool {
	return j != nil && j.State == journalHeld && j.Operation == operationMaintenance
}

// endedHolder returns the holder of a run that ended, whose Lease a new run
// can take over, or "".
func (j *journal) endedHolder() string {
	if !j.ended() {
		return ""
	}
	return j.Holder
}

// refuseUnfinished fails when the release has an unfinished journal, and
// tells how to end it. A new operation calls it before it writes its own
// journal.
func refuseUnfinished(ctx context.Context, k *kube) error {
	j, err := readJournal(ctx, k)
	if err != nil || !j.unfinished() {
		return err
	}
	return j.refusal(k)
}

// refusal is the error of an operation that the unfinished journal stops.
func (j *journal) refusal(k *kube) error {
	return fmt.Errorf("%w: %s by %s is %s; %s", ErrUnfinishedJournal, j.Operation, j.Holder, j.State, j.nextStep(k))
}

// nextStep tells how to end an unfinished journal.
func (j *journal) nextStep(k *kube) string {
	switch {
	case j.State == journalRunning:
		return "wait until it ends. " + deadRunHint(j.Operation)
	case j.State == journalHeld && j.Operation == operationMaintenance:
		return "end the maintenance window with nullify selfhosted maintenance off --apply first"
	case j.State == journalHeld || j.Operation == operationBackup || j.Operation == operationMaintenance:
		return "start the workloads and free the lock with " + startAndUnlock
	case j.Operation == operationUpgrade:
		return "continue it with " + j.resumeCommand("upgrade") + resumeAsks + j.revertHint(k) + j.giveUpHint()
	case j.Operation == operationRestore || j.Operation == operationRollback:
		return fmt.Sprintf("run %s (%s; databases that it did not restore yet: it %s)%s", j.continueCommand(), repeatAsks, replacesData, j.giveUpHint())
	default:
		return fmt.Sprintf("run nullify selfhosted %s again, or end it with nullify selfhosted maintenance off --apply --force", j.Operation)
	}
}

// giveUpHint tells how to end an upgrade, a rollback or a restore that failed,
// without a new run. It is empty after a run that was killed, except before helm
// upgrade: the workloads could start on a release or on databases that are half
// changed. It is also empty when maintenance off refuses to start the workloads,
// or can refuse it because helm upgrade did not finish after migrate up.
func (j *journal) giveUpHint() string {
	switch {
	case j.checkKeysFitData() != nil:
		return ""
	case j.migrateUpRan() && j.step(stepUpgrade).State != stepDone:
		return ""
	case j.beforeHelm():
		return ", or end it with " + startAndUnlock + ": it did not change the release yet"
	case j.Killed:
		return ""
	case j.Operation == operationUpgrade:
		return ", or end it with " + startAndUnlock + j.halfMigratedNote()
	}
	return ", or keep the data as it is and end it with " + startAndUnlock + j.halfRestoredNote()
}

// resumeCommand returns upgrade or migrate up with --resume for the journal. A
// chart that the CLI did not verify must be given again, and so must the flags
// that tell where the release comes from.
func (j *journal) resumeCommand(command string) string {
	resume := "nullify selfhosted " + command + " --resume --apply"
	if !j.ChartVerified && j.Chart != "" {
		resume += " --chart " + shellWord(j.Chart)
	}
	return resume + j.RepeatFlags
}

// continueCommand returns the command that continues an upgrade, a rollback or a
// restore that failed, or the one that starts the workloads. A rollback and a
// restore print there how to confirm them, see repeatAsks.
func (j *journal) continueCommand() string {
	switch {
	case j.continues(operationUpgrade):
		return j.resumeCommand("upgrade")
	case j.continues(operationRollback):
		return j.rollbackCommand()
	case j.continues(operationRestore) && j.Archive != nil:
		return "nullify selfhosted restore --point-in-time " + shellWord(j.Archive.Target) + j.RepeatFlags
	case j.continues(operationRestore) && filepath.IsAbs(j.BackupDir):
		return "nullify selfhosted restore --from " + shellWord(j.BackupDir) + j.RepeatFlags
	case j.continues(operationRestore):
		return "nullify selfhosted restore --stamp " + shellWord(j.BackupDir) + j.RepeatFlags
	}
	return startAndUnlock
}

// rollbackCommand returns the command that takes the release back to the backup
// of the journal.
func (j *journal) rollbackCommand() string {
	if j.BackupStamp != "" {
		return "nullify selfhosted rollback --stamp " + shellWord(j.BackupStamp)
	}
	return "nullify selfhosted rollback --backup " + shellWord(j.BackupDir)
}

// backupName names the backup of the upgrade in a message.
func (j *journal) backupName() string {
	return firstNonEmpty(j.BackupStamp, j.BackupDir)
}

// resumeAsks tells how to confirm resumeCommand("upgrade").
const resumeAsks = " (it asks for the release name; without a terminal, add --yes)"

// repeatAsks tells how to confirm the continueCommand of a rollback or a restore.
const repeatAsks = "the preview prints how to confirm it"

// startAndUnlock is the command that starts the workloads and frees the lock,
// whoever holds it and whatever the journal says.
const startAndUnlock = "nullify selfhosted maintenance off --apply --force"

// endDeadRun returns the command that ends an operation whose run was killed.
// A backup and a maintenance window change no data, so the workloads can start.
// The others can leave the databases or the release half changed: their lock is
// removed, and the workloads stay as they are.
func endDeadRun(operation string) string {
	if operation == operationBackup || operation == operationMaintenance {
		return startAndUnlock
	}
	return "nullify selfhosted maintenance unlock --force"
}

// deadRunHint tells how to end an operation whose run was killed. The CLI
// cannot see whether a run on another machine still lives.
func deadRunHint(operation string) string {
	hint := "When that run no longer runs, for example because it was killed, run " + endDeadRun(operation)
	switch operation {
	case operationBackup, operationMaintenance:
		return hint + ": it starts the workloads, which can be stopped, and frees the lock"
	case operationRestore, operationRollback:
		return hint + " (its preview prints how to confirm it): it frees the lock and prints the next command. Do not start the workloads before that: the databases can be half restored"
	}
	hint += " (its preview prints how to confirm it): it frees the lock and prints the next command, and the workloads stay as they are"
	if operation == operationUpgrade {
		hint += ". helm can outlive that run. " + findHelm
	}
	return hint
}

// halfRestored reports a restore or a rollback that started to load the
// databases and did not finish it.
func (j *journal) halfRestored() bool {
	return j.LoadStarted && !j.stepDone(stepRestore)
}

// halfRestoredNote warns about the start of the workloads after a run that
// started to load the databases and did not finish it, or returns "".
func (j *journal) halfRestoredNote() string {
	if !j.halfRestored() {
		return ""
	}
	return ". That is not safe here: this " + j.Operation + " stopped while it loaded the databases, so some can hold the backup and others the data from before"
}

// halfMigratedNote warns about the start of the workloads after an upgrade
// whose last run of the migrations or of helm upgrade did not finish, or
// returns "".
func (j *journal) halfMigratedNote() string {
	for _, step := range slices.Backward(j.Steps) {
		if step.Name != stepMigrate && step.Name != stepUpgrade {
			continue
		}
		if step.State != stepDone {
			return ". That is not safe here: it starts the workloads, and the databases can be half migrated"
		}
		return ""
	}
	return ""
}

// replacesData warns about the rollback and restore commands in a message.
const replacesData = "replaces the databases with the backup, and the data written since the backup is lost"

// beforeHelm reports an upgrade that stopped before helm upgrade and before
// the migrations, so there is nothing to take back.
func (j *journal) beforeHelm() bool {
	return j.Operation == operationUpgrade && j.FromDeployed != "" && !j.migrationsStarted()
}

// migrationsStarted reports that migrate up or helm upgrade started, so the
// databases can have the new schema, which the earlier release cannot use.
func (j *journal) migrationsStarted() bool {
	return j.step(stepUpgrade).State != "" || j.step(stepMigrate).State != ""
}

// migrateUpRan reports that migrate up started for an upgrade to another schema.
// Until helm makes a new revision, the release is the earlier one.
func (j *journal) migrateUpRan() bool {
	return j.Operation == operationUpgrade && j.step(stepMigrate).State != "" && !j.sameSchema()
}

// sameSchema reports that the release from before the upgrade can run on the
// databases after it.
func (j *journal) sameSchema() bool {
	return j.KeepsSchema || j.MigrationKey != "" && j.MigrationKey == j.TargetMigrationKey
}

// takesBack reports that the backup of the upgrade has the databases from
// before the migrations.
func (j *journal) takesBack() bool {
	return j.backupName() != "" && !j.SkipDatabases && !j.BackupTooLate
}

// startMigrateUp records the start of migrate up, and keeps the time of the first
// one.
func (j *journal) startMigrateUp(now time.Time) {
	if j.MigrateUpAt == nil {
		first := now.UTC()
		if earlier := j.step(stepMigrate); earlier.State != "" {
			first = earlier.At
		}
		j.MigrateUpAt = &first
	}
	j.record(stepMigrate, stepStarted, "", now)
}

// madeTooLate reports that a backup made at the time created has the databases
// from after migrate up started for the unfinished upgrade.
func (j *journal) madeTooLate(created time.Time) bool {
	if !j.unfinished() || !j.migrateUpRan() {
		return false
	}
	started := j.step(stepMigrate).At
	if j.MigrateUpAt != nil {
		started = *j.MigrateUpAt
	}
	return created.After(started)
}

// wayOut returns the commands that end a failed upgrade without --resume.
func (j *journal) wayOut(k *kube) string {
	return firstNonEmpty(strings.TrimPrefix(j.revertHint(k)+j.giveUpHint(), ", or "), "see nullify selfhosted maintenance status")
}

// revertHint tells how to take a failed upgrade back to the release before
// it. rollback needs a complete backup with the databases. Without one, the
// operator restores the provider snapshot, rolls helm back to the revision
// before the upgrade and ends the journal. It is empty before helm upgrade.
func (j *journal) revertHint(k *kube) string {
	if j.beforeHelm() {
		return ""
	}
	if j.takesBack() && j.stepDone(stepBackup) {
		return fmt.Sprintf(", or revert data and chart with %s (the preview prints how to confirm it; it %s)", j.rollbackCommand(), replacesData)
	}
	if j.FromRevision > 0 {
		return fmt.Sprintf(", or revert it: stop the workloads with nullify selfhosted maintenance on --apply, restore the provider snapshot of the databases taken before the upgrade, run nullify selfhosted migrate reset-runtime --apply, "+
			"and only when the databases are back, because the earlier release cannot use the new schema, %s", j.snapshotRevert(k))
	}
	return ""
}

// snapshotRevert names the commands that take a failed upgrade back when the
// databases hold the provider snapshot again.
func (j *journal) snapshotRevert(k *kube) string {
	return k.helmHint(fmt.Sprintf("rollback %s %d", k.release, j.FromRevision)) + " (when helm answers that it did not find an object with the name of an old one, run it a second time), then nullify selfhosted maintenance off --apply --force"
}

// save checks that the run of the journal still holds the maintenance Lease,
// then writes the journal.
func (j *journal) save(ctx context.Context, k *kube, now time.Time) error {
	return j.saveAs(ctx, k, j.Holder, now)
}

// saveAs is save for a run that writes the journal of an earlier run. Each try
// checks the Lease again, so a late try does not replace the journal of the run
// that has the Lease by then.
func (j *journal) saveAs(ctx context.Context, k *kube, holder string, now time.Time) error {
	_, err := reconnect(ctx, func(ctx context.Context) ([]byte, error) {
		if err := checkHolder(ctx, k, holder); err != nil {
			return nil, err
		}
		return nil, j.write(ctx, k, now)
	})
	return err
}

// open writes the first journal of a run that has the Lease and changed nothing
// yet. When that fails, it puts prior back, the journal from before the run,
// and frees the Lease.
func (j *journal) open(ctx context.Context, k *kube, prior *journal, now time.Time) error {
	err := j.save(ctx, k, now)
	if err == nil || errors.Is(err, ErrLeaseLost) {
		return err
	}
	if prior == nil {
		closed := *j
		closed.State, closed.Error = journalAborted, err.Error()
		prior = &closed
	}
	if undoErr := errors.Join(prior.saveAs(ctx, k, j.Holder, now), releaseLease(ctx, k, j.Holder)); undoErr != nil {
		return errors.Join(err, lockKept{fmt.Errorf("%w. This run changed nothing, but the maintenance lock can say that it runs: when the cluster answers again, run %s", undoErr, endDeadRun(j.Operation))})
	}
	return fmt.Errorf("%w. This run changed nothing", err)
}

// fail records the end of a run that keeps the lock, and tells how to continue
// with next. When the record fails, the lock still says that the run is in
// progress, so the command that ends a dead run comes first.
//
// giveUp is the other way out, which only a recorded failure has.
func (j *journal) fail(ctx context.Context, k *kube, now time.Time, runErr error, keeps, next, giveUp string) error {
	if err := j.save(ctx, k, now); err != nil {
		return errors.Join(runErr, j.unrecorded(err, next))
	}
	return lockKept{fmt.Errorf("%w; %s: %s%s", runErr, keeps, next, giveUp)}
}

// unrecorded is the error of a run whose end could not be recorded because of
// err.
func (j *journal) unrecorded(err error, next string) error {
	if errors.Is(err, ErrLeaseLost) {
		return err
	}
	return lockKept{fmt.Errorf("record the end of this %s: %w. So the maintenance lock still says that it runs. When the cluster answers again, run %s first (its preview prints how to confirm it), then %s",
		j.Operation, err, endDeadRun(j.Operation), next)}
}

// complete records a run that finished, and frees its Lease.
func (j *journal) complete(ctx context.Context, k *kube, now time.Time) error {
	j.State = journalDone
	if err := j.save(ctx, k, now); err != nil {
		return j.unrecorded(err, "run the command that it prints as next, if it prints one. Every step of this "+j.Operation+" finished")
	}
	return freeLock(ctx, k, j.Holder, j.Operation)
}

// write writes the journal without a check of the Lease.
func (j *journal) write(ctx context.Context, k *kube, now time.Time) error {
	j.UpdatedAt = now.UTC()
	data, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("encode the maintenance journal: %w", err)
	}
	labels, annotations := secretMetadata(k.release)
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata":   map[string]any{"name": maintenanceName(k.release), "labels": labels, "annotations": annotations},
		"data":       map[string]string{journalKey: string(data)},
	})
	if err != nil {
		return fmt.Errorf("encode ConfigMap %s: %w", maintenanceName(k.release), err)
	}
	args := k.kubectlArgs([]string{"--namespace", k.namespace, "apply", maintenanceFieldManager, "--filename", "-"})
	if _, err := capture(ctx, bytes.NewReader(manifest), "kubectl apply", "kubectl", args...); err != nil {
		return fmt.Errorf("write the maintenance journal %s: %w", maintenanceName(k.release), err)
	}
	return nil
}

// finished reports whether the step is done or skipped.
func (j *journal) finished(step string) bool {
	return slices.ContainsFunc(j.Steps, func(s journalStep) bool {
		return s.Name == step && (s.State == stepDone || s.State == stepSkipped)
	})
}

// record sets the state of a step, replacing an earlier record of the step.
func (j *journal) record(step, state, detail string, now time.Time) {
	j.Steps = slices.DeleteFunc(j.Steps, func(s journalStep) bool { return s.Name == step })
	j.Steps = append(j.Steps, journalStep{Name: step, State: state, At: now.UTC(), Detail: detail})
}

// forget removes the records of the steps, so that the run does them again.
func (j *journal) forget(steps ...string) {
	j.Steps = slices.DeleteFunc(j.Steps, func(s journalStep) bool { return slices.Contains(steps, s.Name) })
}

// step returns the record of a step, or an empty one.
func (j *journal) step(name string) journalStep {
	for _, s := range j.Steps {
		if s.Name == name {
			return s
		}
	}
	return journalStep{}
}

// stepDone reports whether the journal records the step as done.
func (j *journal) stepDone(name string) bool {
	return j.step(name).State == stepDone
}

// failedStep returns the name of the step that failed last, or "". The
// steps are in the order of their records, so an earlier failure of another
// command, such as migrate up --resume, does not hide the step that failed
// in the last run.
func (j *journal) failedStep() string {
	for _, s := range slices.Backward(j.Steps) {
		if s.State == stepFailed {
			return s.Name
		}
	}
	return ""
}

// print writes the journal as text.
func (j *journal) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, "operation %s by %s: %s (started %s, updated %s)\n", j.Operation, j.Holder, j.State,
		j.StartedAt.Format(time.RFC3339), j.UpdatedAt.Format(time.RFC3339))
	if j.From != "" || j.To != "" {
		_, _ = fmt.Fprintf(w, "  from %s to %s\n", firstNonEmpty(j.From, "unknown"), firstNonEmpty(j.To, j.ChartVersion, "unknown"))
	}
	if j.backupName() != "" {
		note := ""
		if j.BackupTooLate {
			note = " (made after the migrations started, so it cannot take the upgrade back)"
		}
		_, _ = fmt.Fprintf(w, "  backup %s%s\n", j.backupName(), note)
	}
	if len(j.Removed) > 0 {
		_, _ = fmt.Fprintf(w, "  deletes the objects of the interrupted upgrade: %s\n", strings.Join(j.Removed, ", "))
	}
	if len(j.Left) > 0 {
		_, _ = fmt.Fprintf(w, "  does not delete these objects of the interrupted upgrade: %s\n", strings.Join(j.Left, ", "))
	}
	for _, s := range j.Steps {
		line := fmt.Sprintf("  %-8s %-10s %s", s.State, s.Name, s.At.Format(time.RFC3339))
		if s.Detail != "" {
			line += "  " + s.Detail
		}
		_, _ = fmt.Fprintln(w, line)
	}
	if j.Error != "" {
		_, _ = fmt.Fprintf(w, "  error: %s\n", j.Error)
	}
}
