package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// maintenanceOn takes the maintenance Lease and stops everything of the
// release that writes to the databases, for work that needs the release
// stopped. maintenanceOff undoes it.
func maintenanceOn(ctx context.Context, k *kube, timeout string) error {
	values, err := installedRelease(ctx, k)
	if err != nil {
		return err
	}
	holder := holderIdentity()
	lease, err := acquireLease(ctx, k, holder, operationMaintenance, time.Now())
	if err != nil {
		return err
	}
	j := &journal{Operation: operationMaintenance, Holder: holder, State: journalRunning, StartedAt: time.Now().UTC(), lease: lease}
	if err := j.save(ctx, k, time.Now()); err != nil {
		return err
	}
	if err := quiesce(ctx, k, values, timeout); err != nil {
		j.record(stepQuiesce, stepFailed, err.Error(), time.Now())
		return errors.Join(fmt.Errorf("%w; nullify selfhosted maintenance off --apply starts what stopped", err), j.save(ctx, k, time.Now()))
	}
	j.record(stepQuiesce, stepDone, "", time.Now())
	if err := j.save(ctx, k, time.Now()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s is in maintenance mode: the workloads are stopped and the CronJobs suspended. nullify selfhosted maintenance off --apply starts them\n", k.release)
	return nil
}

// maintenanceOff starts the stopped workloads, resumes the CronJobs, closes
// the journal and frees the Lease. It takes the Lease first, so it refuses a
// Lease that another operator holds.
func maintenanceOff(ctx context.Context, k *kube, timeout string) error {
	holder := holderIdentity()
	j, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	operation := operationMaintenance
	if j != nil && j.State != journalDone {
		operation = j.Operation
		if j.Operation == operationUpgrade && j.failedStep() == stepUpgrade {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the upgrade to %s stopped in helm upgrade; the workloads start on the chart of the current revision\n", firstNonEmpty(j.To, j.ChartVersion, "the target"))
		}
	}
	if _, err := acquireLease(ctx, k, holder, operation, time.Now()); err != nil {
		return err
	}
	if err := resumeWorkloads(ctx, k, timeout); err != nil {
		return err
	}
	if j != nil && j.State != journalDone {
		j.Holder, j.State, j.lease = holder, journalDone, nil
		if j.Operation != operationMaintenance {
			j.Error = "ended by nullify selfhosted maintenance off"
		}
		j.record(stepResume, stepDone, "", time.Now())
		if err := j.save(ctx, k, time.Now()); err != nil {
			return err
		}
	}
	if err := deleteLease(ctx, k); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(k.stdout, "release %s left maintenance mode\n", k.release)
	return nil
}

// maintenanceState is the maintenance Lease and the journal of a release.
type maintenanceState struct {
	Lock    string            `json:"lock"`
	Lease   *maintenanceLease `json:"lease,omitempty"`
	Expires *time.Time        `json:"expires,omitempty"`
	Journal *journal          `json:"journal,omitempty"`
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
	state.Journal, err = readJournal(ctx, k)
	return state, err
}

// print writes the state as text.
func (s maintenanceState) print(out io.Writer) {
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

// maintenanceUnlock deletes the Lease of the release whoever holds it, and
// marks a running journal as failed. The workloads stay as they are.
// Without apply it only prints the lock that it would remove.
func maintenanceUnlock(ctx context.Context, k *kube, in io.Reader, apply, yes bool) error {
	lease, err := readLease(ctx, k)
	if err != nil {
		return err
	}
	if lease == nil {
		_, _ = fmt.Fprintf(k.stdout, "release %s has no maintenance lock\n", k.release)
		return nil
	}
	if !apply {
		_, _ = fmt.Fprintf(k.stdout, "dry run: would remove the maintenance lock of release %s: %s. Add --apply\n", k.release, lease.describe())
		return nil
	}
	if !yes {
		_, _ = fmt.Fprintf(k.stdout, "Remove the maintenance lock of release %s: %s. Do this only when that operation no longer runs. Type the release name (%s) to continue: ",
			k.release, lease.describe(), k.release)
		if err := confirm(in, k.release); err != nil {
			return err
		}
	}
	if err := deleteLease(ctx, k); err != nil {
		return err
	}

	j, err := readJournal(ctx, k)
	if err != nil {
		return err
	}
	if j != nil && j.State == journalRunning {
		j.State, j.Error = journalFailed, "unlocked by "+holderIdentity()+" with nullify selfhosted maintenance unlock --force"
		if err := j.save(ctx, k, time.Now()); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(k.stdout, "maintenance lock of release %s removed; the workloads stay as they are (nullify selfhosted maintenance status shows the journal)\n", k.release)
	return nil
}
