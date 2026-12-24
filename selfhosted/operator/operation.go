package operator

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// beginOperation takes the maintenance Lease for the holder of j and writes j,
// its first journal. When that write fails, it puts prior back, the journal
// from before the run, and frees the Lease. ended is as in acquireLease.
func beginOperation(ctx context.Context, k *kube, j, prior *journal, ended string) error {
	if _, err := acquireLease(ctx, k, j.Holder, j.Operation, time.Now(), ended); err != nil {
		return err
	}
	return j.open(ctx, k, prior, time.Now())
}

// maintenanceOperation runs the steps of an upgrade, a rollback, a restore or
// a backup that stops the workloads, and records them in its journal. journal
// is nil for a run that writes none.
type maintenanceOperation struct {
	k       *kube
	journal *journal
	// cleanup writes the journal. A signal does not cancel it.
	cleanup context.Context
	now     func() time.Time
}

// step runs one step and saves its result, also of a step that failed. It does
// not run a step that an earlier run finished, and starts no step after ctx is
// cancelled.
func (m maintenanceOperation) step(ctx context.Context, name string, skip bool, run func(context.Context) error) error {
	if m.journal != nil && m.journal.finished(name) {
		_, _ = fmt.Fprintf(m.k.stderr, "nullify selfhosted: step %s finished in an earlier run of this %s, so it does not run again\n", name, m.journal.Operation)
		return nil
	}
	if skip {
		return m.record(name, stepSkipped, "")
	}
	if ctx.Err() != nil {
		cause := context.Cause(ctx)
		return errors.Join(fmt.Errorf("step %s: %w", name, cause), m.record(name, stepFailed, "did not start: "+cause.Error()))
	}

	_, _ = fmt.Fprintf(m.k.stderr, "nullify selfhosted: step %s\n", name)
	if err := run(ctx); err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(err, cause) {
			err = errors.Join(cause, err)
		}
		return errors.Join(fmt.Errorf("step %s: %w", name, err), m.record(name, stepFailed, err.Error()))
	}
	return m.record(name, stepDone, "")
}

func (m maintenanceOperation) record(name, state, detail string) error {
	if m.journal == nil {
		return nil
	}
	m.journal.record(name, state, detail, m.now())
	return m.journal.save(m.cleanup, m.k, m.now())
}

// endedWith sets the state and the error of a run that ended with err and
// that a later run can continue.
func (j *journal) endedWith(err error) {
	j.State, j.Error = journalFailed, err.Error()
	if errors.Is(err, ErrInterrupted) {
		j.State = journalInterrupted
	}
}
