package operator

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	vulnDataImportCheck = "vulnerability data import"
	// firstImportFailures is the number of failed runs in a row that makes the
	// first import a failed check. The chart keeps the last 3 failed Jobs.
	firstImportFailures = 3
	firstImportFix      = "nullify selfhosted logs vulndb-refresh shows the error; the CronJob vulndb-first-import starts the next run on its schedule"
)

// firstImport is the state of the first vulnerability data import of a release.
type firstImport struct {
	// sources run now; the oldest started at started.
	sources []string
	started time.Time
	// failures counts the failed runs since the last run that succeeded.
	// cause names the container that failed and its last error.
	failures int
	cause    string
	// stuck says why the Pod of the import does not start, and stuckFix what
	// to do.
	stuck    string
	stuckFix string
}

// readFirstImport reads the Jobs of the first import and their Pods.
func readFirstImport(ctx context.Context, k *kube, pods podList, now time.Time) (firstImport, error) {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs"); err != nil {
		return firstImport{}, fmt.Errorf("read the Jobs of the first vulnerability data import: %w", err)
	}
	return firstImportState(jobs, pods, k.release, now), nil
}

// checkFirstImport reports the first import, whose failed sources the matcher
// does not report when the data that it matches with is fresh.
func checkFirstImport(ctx context.Context, k *kube, r *report) {
	now := time.Now()
	pods, err := releasePods(ctx, k)
	if err != nil {
		r.fail(vulnDataImportCheck, err.Error())
		return
	}
	state, err := readFirstImport(ctx, k, pods, now)
	if err != nil {
		r.fail(vulnDataImportCheck, err.Error())
		return
	}
	r.add(state.resultFor(now, coreVulnDataReady(r)))
}

// coreVulnDataReady reports whether an earlier check in r already proved that
// the core vulnerability data (OSV) is fresh.
func coreVulnDataReady(r *report) bool {
	if r == nil {
		return false
	}
	for _, result := range r.results {
		if result.check == "vulnerability data" && result.status == statusPass {
			return true
		}
	}
	return false
}

func firstImportState(jobs jobList, pods podList, release string, now time.Time) firstImport {
	imports := podList{Items: slices.DeleteFunc(slices.Clone(pods.Items), func(p pod) bool {
		return !isFirstImportJob(p.jobName(), release)
	})}
	state := firstImport{}
	state.sources, state.started = vulnDataImport(imports)

	items := slices.DeleteFunc(slices.Clone(jobs.Items), func(j job) bool { return !isFirstImportJob(j.Metadata.Name, release) })
	slices.SortFunc(items, func(a, b job) int {
		return strings.Compare(b.Metadata.CreationTimestamp, a.Metadata.CreationTimestamp)
	})
	for _, j := range items {
		if j.condition("Complete") {
			break
		}
		if !j.condition("Failed") {
			continue
		}
		state.failures++
		if state.cause == "" {
			state.cause = failedContainer(imports, j.Metadata.Name)
		}
	}

	if len(state.sources) == 0 {
		waiting := podList{Items: slices.DeleteFunc(imports.Items, func(p pod) bool { return p.Status.Phase != "Pending" && p.Status.Phase != "Running" })}
		if stuck := podStartupResult(waiting, now, ""); stuck.status != statusPass {
			state.stuck, state.stuckFix = stuck.detail, stuck.fix
		}
	}
	return state
}

func (p pod) jobName() string {
	return firstNonEmpty(p.Metadata.Labels["batch.kubernetes.io/job-name"], p.Metadata.Labels["job-name"])
}

func (j job) condition(conditionType string) bool {
	for _, condition := range j.Status.Conditions {
		if condition.Type == conditionType && condition.Status == "True" {
			return true
		}
	}
	return false
}

// failedContainer names the container that failed in the newest Pod of a Job
// that has one, with the last error of its termination message.
func failedContainer(pods podList, jobName string) string {
	var newest time.Time
	cause := ""
	for _, p := range pods.Items {
		if p.jobName() != jobName || p.Metadata.CreationTimestamp.Before(newest) {
			continue
		}
		for _, status := range append(slices.Clone(p.Status.InitContainerStatuses), p.Status.ContainerStatuses...) {
			terminated := status.State.Terminated
			if terminated == nil || terminated.ExitCode == 0 {
				continue
			}
			newest = p.Metadata.CreationTimestamp
			cause = fmt.Sprintf("%s ended with exit code %d", status.Name, terminated.ExitCode)
			if message := strings.TrimSpace(terminated.Message); message != "" {
				cause += ": " + truncate(cell(lastError(message)), 240)
			}
			break
		}
	}
	return cause
}

// unfinished describes an import that runs, failed or does not start. It is
// empty when the import holds nothing back.
func (f firstImport) unfinished(now time.Time) string {
	var parts []string
	if len(f.sources) > 0 {
		parts = append(parts, fmt.Sprintf("importing %s for %s", strings.Join(f.sources, ", "), now.Sub(f.started).Round(time.Minute)))
	}
	if f.failures > 0 {
		failed := fmt.Sprintf("the last %d runs failed", f.failures)
		if f.failures == 1 {
			failed = "the last run failed"
		}
		if f.cause != "" {
			failed += ": " + f.cause
		}
		parts = append(parts, failed)
	}
	if f.stuck != "" {
		parts = append(parts, f.stuck)
	}
	return strings.Join(parts, "; ")
}

// result is the row of the first import. It needs action when no run of the
// import can end on its own.
func (f firstImport) result(now time.Time) checkResult {
	return f.resultFor(now, false)
}

// resultFor is result when coreDataReady tells whether the core vulnerability
// data is already populated and fresh.
func (f firstImport) resultFor(now time.Time, coreDataReady bool) checkResult {
	result := checkResult{check: vulnDataImportCheck, status: statusWarn, detail: f.unfinished(now)}
	switch {
	case result.detail == "":
		return checkResult{check: vulnDataImportCheck, status: statusPass, detail: "no import runs"}
	case f.failures > 0:
		result.fix, result.needsAction = firstImportFix, len(f.sources) == 0
		if f.failures >= firstImportFailures {
			result.status = statusFail
		}
	case f.stuck != "":
		result.fix, result.needsAction = f.stuckFix, true
	default:
		result.fix = "wait; nullify selfhosted logs vulndb-refresh shows the import"
	}
	if !coreDataReady {
		result.detail += "; dependency (SCA) findings start when the import ends"
	}
	return result
}
