package operator

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	backfillCheck = "data backfill"
	// backfillComponent is the component of the CronJob that finishes the
	// data backfills of an upgrade. It runs while the workloads run, for
	// minutes or hours, so no command waits for it.
	backfillComponent = "backfill"
	// backfillKeyLabel holds the migration key of the release on the CronJob.
	backfillKeyLabel = "nullify.io/backfill-key"
	// backfillCompletedAnnotation holds the migration key of the last
	// complete backfill. Helm keeps it in an upgrade, so only a value that
	// equals the label means complete.
	backfillCompletedAnnotation = "nullify.io/backfill-completed"
)

// backfillState is the state of the data backfill of the installed release.
type backfillState struct {
	// cronJob is the name of the CronJob, empty for a release without one.
	cronJob string
	// active is the Job that runs now.
	active string
	// failure says why the last run that ended failed.
	failure string
	// completed is the newest Job that ended with Complete while the CronJob
	// has not yet recorded backfillCompletedAnnotation.
	completed string
	// complete is true when the backfill of the installed release found no
	// row that is left.
	complete bool
	// suspended is true when the CronJob starts no run.
	suspended bool
}

func readBackfill(ctx context.Context, k *kube) (backfillState, error) {
	selector := releaseSelector(k.release) + ",app.kubernetes.io/component=" + backfillComponent
	var cronJobs cronJobList
	if err := k.getJSON(ctx, &cronJobs, "cronjobs", "--selector", selector); err != nil {
		return backfillState{}, fmt.Errorf("read the data backfill CronJob: %w", err)
	}
	if len(cronJobs.Items) == 0 {
		return backfillState{}, nil
	}
	cronJob := cronJobs.Items[0]
	key := cronJob.Metadata.Labels[backfillKeyLabel]
	state := backfillState{
		cronJob:   cronJob.Metadata.Name,
		suspended: cronJob.Spec.Suspend,
		complete:  key != "" && cronJob.Metadata.Annotations[backfillCompletedAnnotation] == key,
	}
	if state.complete {
		return state, nil
	}

	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", selector); err != nil {
		return backfillState{}, fmt.Errorf("read the data backfill Jobs: %w", err)
	}
	// Kubernetes writes every creation time in UTC in one format, so the text
	// order is the time order.
	slices.SortFunc(jobs.Items, func(a, b job) int {
		return strings.Compare(b.Metadata.CreationTimestamp, a.Metadata.CreationTimestamp)
	})
	for _, j := range jobs.Items {
		if !j.finished() {
			state.active = firstNonEmpty(state.active, j.Metadata.Name)
			continue
		}
		if j.condition("Failed") {
			var pods podList
			if err := k.getJSON(ctx, &pods, "pods", "--selector", "batch.kubernetes.io/job-name="+j.Metadata.Name); err != nil {
				return backfillState{}, fmt.Errorf("read the Pods of Job %s: %w", j.Metadata.Name, err)
			}
			state.failure = "Job " + j.Metadata.Name + " failed"
			if cause := failedContainer(pods, j.Metadata.Name); cause != "" {
				state.failure += ": " + cause
			}
		} else {
			state.completed = j.Metadata.Name
		}
		break
	}
	return state, nil
}

func (s backfillState) result() checkResult {
	const logs = "nullify selfhosted logs " + backfillComponent
	switch {
	case s.complete:
		return checkResult{check: backfillCheck, status: statusPass, detail: "complete"}
	case s.active != "" && s.failure != "":
		return checkResult{check: backfillCheck, status: statusWarn, detail: "Job " + s.active + " runs; the run before it: " + s.failure,
			fix: logs + " shows the error of a run"}
	case s.active != "":
		return checkResult{check: backfillCheck, status: statusWarn,
			detail: "Job " + s.active + " runs; the application works while it runs, and a large install can need hours",
			fix:    "wait for it before the next upgrade; " + logs + " shows its progress"}
	case s.failure != "":
		return checkResult{check: backfillCheck, status: statusFail, detail: s.failure + "; the next run starts within minutes and continues from the rows that are left",
			fix: logs + " shows the error; when the cause is fixed, nullify selfhosted migrate backfill --apply starts a run now"}
	case s.suspended:
		return checkResult{check: backfillCheck, status: statusWarn, detail: "not finished, and CronJob " + s.cronJob + " is suspended",
			fix: "nullify selfhosted maintenance status shows an open maintenance window; without one, nullify selfhosted migrate backfill --apply starts a run"}
	case s.completed != "":
		return checkResult{
			check:  backfillCheck,
			status: statusWarn,
			detail: "backfill drained; awaiting confirmation run (last Job " + s.completed + " completed)",
			fix:    "no action needed; CronJob " + s.cronJob + " confirms completion on its schedule (" + logs + " shows the last run)",
		}
	default:
		return checkResult{check: backfillCheck, status: statusWarn, detail: "waiting to start", fix: "it starts within minutes; run the check again"}
	}
}

// checkBackfill reports the data backfill of the release. A release without
// one has no row.
func checkBackfill(ctx context.Context, k *kube, r *report) {
	state, err := readBackfill(ctx, k)
	switch {
	case err != nil:
		r.fail(backfillCheck, err.Error())
	case state.cronJob != "":
		r.add(state.result())
	}
}

// warnBackfill is checkBackfill without a failure and without a row for a
// complete backfill. The upgrade prints the status after helm, and a failed
// status rolls the release back.
func warnBackfill(ctx context.Context, k *kube, r *report) {
	state, err := readBackfill(ctx, k)
	if err != nil {
		r.warn(backfillCheck, err.Error())
		return
	}
	if state.cronJob == "" {
		return
	}
	if result := state.result(); result.status != statusPass {
		result.status = statusWarn
		r.add(result)
	}
}

// checkBackfillFinished stops an upgrade while the backfill of the installed
// release runs: the migrations of the next release can need it. A failed
// backfill is only a warning, because the next release can hold its repair.
func checkBackfillFinished(ctx context.Context, k *kube, r *report) {
	state, err := readBackfill(ctx, k)
	switch {
	case err != nil:
		r.fail(backfillCheck, err.Error())
	case state.active != "":
		result := state.result()
		result.status = statusFail
		r.add(result)
	case state.failure != "":
		r.warn(backfillCheck, state.failure+"; the backfill of the new release continues from the rows that are left")
	}
}

// reopenBackfill makes the data backfill run again after a restore of the
// databases: the restored data can have rows that the backfill completed
// before. It runs while the CronJobs are suspended, and the backfill starts
// when they continue.
func reopenBackfill(ctx context.Context, k *kube) error {
	state, err := readBackfill(ctx, k)
	if err != nil {
		return err
	}
	if state.cronJob == "" {
		return nil
	}
	if err := k.patch(ctx, "cronjob/"+state.cronJob, map[string]any{backfillCompletedAnnotation: nil, suspendAnnotation: "false"}, map[string]any{}); err != nil {
		return fmt.Errorf("make the data backfill run again: %w", err)
	}
	return nil
}

// startBackfill starts a run of the data backfill now, not at the next time
// of its schedule. It does not wait for the run.
func startBackfill(ctx context.Context, k *kube, apply bool) (string, error) {
	state, err := readBackfill(ctx, k)
	if err != nil {
		return "", err
	}
	if state.cronJob == "" {
		return "", fmt.Errorf("%w: the installed release has no data backfill", ErrMigrationUnsupported)
	}
	if state.active != "" {
		_, _ = fmt.Fprintf(k.stdout, "data backfill: Job %s runs. Nothing to start\n", state.active)
		return state.active, nil
	}
	if !apply {
		_, _ = fmt.Fprintf(k.stdout, "data backfill: %s\ndry run: would start a run of CronJob %s. Add --apply to start it\n", state.result().detail, state.cronJob)
		return "", nil
	}

	started := fmt.Sprintf("%s-%d", name(k.release, backfillComponent+"-now"), time.Now().Unix())
	if err := underLease(ctx, k, operationBackfill, func(ctx context.Context) error {
		_, err := k.kubectlIn(ctx, "create", "job", started, "--from=cronjob/"+state.cronJob)
		return err
	}); err != nil {
		return "", fmt.Errorf("start the data backfill: %w", err)
	}
	_, _ = fmt.Fprintf(k.stdout, "started Job %s; it continues from the rows that are left. nullify selfhosted logs %s shows its progress, and nullify selfhosted health shows when it is complete\n", started, backfillComponent)
	return started, nil
}
