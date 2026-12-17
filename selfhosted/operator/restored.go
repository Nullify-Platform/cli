package operator

import (
	"context"
	"fmt"
	"os"
	"time"
)

// backupIdentity names the backup of a rollback or a restore: the folder and
// the checksum of its checksums file, or the stamp of an in-cluster backup.
type backupIdentity struct {
	dir    string
	sha256 string
	stamp  string
}

// matches reports whether the journal is of the same backup. A journal of an
// older CLI has no checksum, and it can hold a relative path.
func (b backupIdentity) matches(j *journal) bool {
	switch {
	case b.stamp != "":
		return j.BackupDir == b.stamp
	case j.BackupSHA256 != "" || b.sha256 == "":
		return j.BackupSHA256 == b.sha256 && (b.sha256 != "" || sameFolder(j.BackupDir, b.dir))
	}
	return sameFolder(j.BackupDir, b.dir)
}

// sameFolder reports whether two paths name one folder.
func sameFolder(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// keepsRestoredData reports whether an unfinished run of the operation already
// restored this backup, so this run must only finish the other steps. It fails
// when this run would restore the databases again after the application may
// have written to them, and when the journal does not tell. A restore that
// finished can run again: its confirmation names the data that is lost.
func keepsRestoredData(prior *journal, operation string, backup backupIdentity, again bool) (bool, error) {
	if again || prior == nil || prior.Operation != operation || (operation == operationRestore && prior.State == journalDone) {
		return false, nil
	}
	if !prior.recordsRestore() {
		return false, fmt.Errorf("%w: the last %s (started %s, backup %s) did not finish, and its journal does not tell whether it restored the databases. "+
			"If it did, to restore them again loses all the data written since. If you want that, add --restore-again. Nothing changed",
			ErrInvalidOption, operation, prior.StartedAt.Format(time.RFC3339), prior.BackupDir)
	}
	if !prior.stepDone(stepRestore) {
		return false, nil
	}
	if prior.unfinished() && backup.matches(prior) {
		return true, nil
	}
	return false, fmt.Errorf("%w: a %s already restored the databases at %s, from the backup %s. To restore databases now loses all the data written since. "+
		"If you want that, add --restore-again. nullify selfhosted maintenance status shows that %s. Nothing changed",
		ErrInvalidOption, operation, prior.step(stepRestore).At.Format(time.RFC3339), prior.BackupDir, operation)
}

// recordsRestore reports whether the journal tells if the databases were
// restored. The restore of an older CLI records every failure as a failure of
// the step restore and no step quiesce, and a run that was killed writes no
// failure.
func (j *journal) recordsRestore() bool {
	switch j.step(stepRestore).State {
	case stepDone:
		return true
	case stepFailed:
		return j.stepDone(stepQuiesce)
	}
	return j.State != journalForced || j.failedStep() != ""
}

// repeatNote tells the operator of a failed run that the databases are
// restored and that a repeat keeps them, or "".
func (j *journal) repeatNote() string {
	if !j.stepDone(stepRestore) {
		return ""
	}
	return fmt.Sprintf(" with the same backup. The databases were restored at %s. To repeat the %s is safe: it does not restore them again, so the data written since then stays",
		j.step(stepRestore).At.Format(time.RFC3339), j.Operation)
}

// runStep runs one step of a rollback or a restore and writes its result to
// the journal on cleanup, which a signal does not cancel. It skips a step that
// an earlier run finished.
func runStep(cleanup context.Context, k *kube, j *journal, name string, run func() error) error {
	if j.stepDone(name) {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: step %s finished in an earlier run of this %s; skipped, so the data written since then stays\n", name, j.Operation)
		return nil
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: step %s\n", name)
	if err := run(); err != nil {
		j.record(name, stepFailed, err.Error(), time.Now())
		return fmt.Errorf("step %s: %w", name, err)
	}
	j.record(name, stepDone, "", time.Now())
	return j.save(cleanup, k, time.Now())
}
