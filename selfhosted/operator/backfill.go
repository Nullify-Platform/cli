package operator

import (
	"context"
	"fmt"
	"strings"
)

const (
	backfillCheck = "data backfill"
	// backfillComponent is the component of the release Job that finishes the
	// data backfills of an upgrade. It runs while the workloads run, for
	// minutes or hours, so no command waits for it.
	backfillComponent = "backfill"
)

func backfillSelector(release string) string {
	return releaseSelector(release) + ",app.kubernetes.io/component=" + backfillComponent
}

func (j job) backfill() bool {
	return j.Metadata.Labels["app.kubernetes.io/component"] == backfillComponent
}

// checkBackfill reports the backfill Job of the release. A release without
// one has no row.
func checkBackfill(ctx context.Context, k *kube, r *report) {
	result, err := backfillResult(ctx, k)
	if err != nil {
		r.fail(backfillCheck, err.Error())
		return
	}
	if result.check != "" {
		r.add(result)
	}
}

// checkBackfillFinished stops an upgrade while the backfill of the installed
// release is not complete: the migrations of the next release can need it.
func checkBackfillFinished(ctx context.Context, k *kube, r *report) {
	result, err := backfillResult(ctx, k)
	if err != nil {
		r.fail(backfillCheck, err.Error())
		return
	}
	if result.check != "" && result.status != statusPass {
		result.status = statusFail
		r.add(result)
	}
}

func backfillResult(ctx context.Context, k *kube) (checkResult, error) {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", backfillSelector(k.release)); err != nil {
		return checkResult{}, fmt.Errorf("read the data backfill Job: %w", err)
	}
	if len(jobs.Items) == 0 {
		return checkResult{}, nil
	}

	var running, failed []string
	for _, j := range jobs.Items {
		switch {
		case j.condition("Failed"):
			var pods podList
			if err := k.getJSON(ctx, &pods, "pods", "--selector", "batch.kubernetes.io/job-name="+j.Metadata.Name); err != nil {
				return checkResult{}, fmt.Errorf("read the Pods of Job %s: %w", j.Metadata.Name, err)
			}
			detail := "Job " + j.Metadata.Name + " failed"
			if cause := failedContainer(pods, j.Metadata.Name); cause != "" {
				detail += ": " + cause
			}
			failed = append(failed, detail)
		case !j.condition("Complete"):
			running = append(running, "Job "+j.Metadata.Name)
		}
	}
	switch {
	case len(failed) > 0:
		return checkResult{check: backfillCheck, status: statusFail, detail: strings.Join(failed, "; "),
			fix: "nullify selfhosted logs " + backfillComponent + " shows the error. Fix the cause, then delete the Job and run nullify selfhosted upgrade --apply with the installed release: it starts the backfill again"}, nil
	case len(running) > 0:
		return checkResult{check: backfillCheck, status: statusWarn,
			detail: strings.Join(running, ", ") + " runs; the application works while it runs, and a large install can need hours",
			fix:    "wait for it before the next upgrade; nullify selfhosted logs " + backfillComponent + " shows its progress"}, nil
	}
	return checkResult{check: backfillCheck, status: statusPass, detail: "complete"}, nil
}

// setBackfillsSuspended stops or continues the unfinished backfill Jobs.
// Nothing creates a deleted release Job again after a maintenance window, so
// they are suspended and not deleted.
func setBackfillsSuspended(ctx context.Context, k *kube, suspended bool) error {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", backfillSelector(k.release)); err != nil {
		return fmt.Errorf("list the data backfill Jobs: %w", err)
	}
	for _, j := range jobs.Items {
		if j.finished() || j.Spec.Suspend == suspended {
			continue
		}
		if err := k.patch(ctx, "job/"+j.Metadata.Name, nil, map[string]any{"suspend": suspended}); err != nil {
			return fmt.Errorf("set suspend %t on Job %s: %w", suspended, j.Metadata.Name, err)
		}
	}
	return nil
}

// deleteBackfills removes the backfill Jobs after a restore of the databases,
// so helm creates the Job again and it runs on the restored data.
func deleteBackfills(ctx context.Context, k *kube, timeout string) error {
	if _, err := k.kubectlIn(ctx, "delete", "jobs", "--selector", backfillSelector(k.release), "--cascade=foreground", "--timeout="+timeout); err != nil {
		return fmt.Errorf("delete the data backfill Job, so it runs again on the restored databases: %w", err)
	}
	return nil
}
