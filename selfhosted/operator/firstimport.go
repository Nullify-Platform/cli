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
	bundleImportFix     = "nullify selfhosted logs vulndb-refresh shows the error; the CronJob vulndb-bundle starts the next run on its schedule"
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
	return readFirstImportFor(ctx, k, pods, now, false)
}

func readFirstImportFor(ctx context.Context, k *kube, pods podList, now time.Time, bundleMode bool) (firstImport, error) {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs"); err != nil {
		return firstImport{}, fmt.Errorf("read the Jobs of the first vulnerability data import: %w", err)
	}
	return firstImportStateFor(jobs, pods, k.release, now, bundleMode), nil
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
	bundleMode := isVulnDataBundleMode(ctx, k)
	state, err := readFirstImportFor(ctx, k, pods, now, bundleMode)
	if err != nil {
		r.fail(vulnDataImportCheck, err.Error())
		return
	}
	r.add(state.resultForMode(now, coreVulnDataReady(r), bundleMode))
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

// stopImportFlag accepts that an operation stops the first import.
const stopImportFlag = "stop-vulnerability-import"

const stopImportUsage = "also stop a running first vulnerability data import: its unfinished sources start again from the beginning afterwards, which can take hours"

// refuseRunningImport refuses an operation that stops the workloads while the
// first import runs, because the unfinished sources of the import lose their
// work and start again.
func refuseRunningImport(ctx context.Context, k *kube) error {
	pods, err := releasePods(ctx, k)
	if err != nil {
		return fmt.Errorf("find out whether the first vulnerability data import runs: %w", err)
	}
	now := time.Now()
	bundleMode := slices.ContainsFunc(pods.Items, func(p pod) bool {
		return isBundleImportJob(p.jobName(), k.release)
	}) && isVulnDataBundleMode(ctx, k)
	state := firstImportStateFor(jobList{}, pods, k.release, now, bundleMode)
	if len(state.sources) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s. Stopping the workloads now loses the work of these sources, and they start again from the beginning. "+
		"Nothing changed. Wait until nullify selfhosted health reports that no import runs, and run the same command again; or add --%s to stop the import",
		ErrFirstImportRuns, state.unfinished(now), stopImportFlag)
}

func firstImportState(jobs jobList, pods podList, release string, now time.Time) firstImport {
	return firstImportStateFor(jobs, pods, release, now, false)
}

func firstImportStateFor(jobs jobList, pods podList, release string, now time.Time, bundleMode bool) firstImport {
	imports := podList{Items: slices.DeleteFunc(slices.Clone(pods.Items), func(p pod) bool {
		return !isVulnImportJob(p.jobName(), release, bundleMode)
	})}
	state := firstImport{}
	state.sources, state.started = vulnDataImport(imports)

	items := slices.DeleteFunc(slices.Clone(jobs.Items), func(j job) bool { return !isVulnImportJob(j.Metadata.Name, release, bundleMode) })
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
			if meaning := exitMeaning(terminated.Reason, terminated.ExitCode); meaning != "" {
				cause += " (" + meaning + ")"
			}
			if message := reportedError(terminated.Message); message != "" {
				cause += ": " + truncate(cell(message), 240)
			} else {
				cause += "; its log ends without an error"
			}
			break
		}
	}
	return cause
}

// exitMeaning says what ended a container that did not end by itself, or
// nothing when the container ended with its own error.
func exitMeaning(reason string, code int) string {
	switch {
	case reason == "OOMKilled":
		return "out of memory: it went over its memory limit"
	case code == 137:
		return "killed from outside: the node, an eviction or a deleted Pod stopped it"
	case code == 143:
		return "stopped from outside: its Job or Pod was deleted, or its node drained"
	}
	return ""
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
	return f.resultForMode(now, coreDataReady, false)
}

func (f firstImport) resultForMode(now time.Time, coreDataReady, bundleMode bool) checkResult {
	result := checkResult{check: vulnDataImportCheck, status: statusWarn, detail: f.unfinished(now)}
	fix := firstImportFix
	if bundleMode {
		fix = bundleImportFix
	}
	switch {
	case result.detail == "":
		return checkResult{check: vulnDataImportCheck, status: statusPass, detail: "no import runs"}
	case f.failures > 0:
		result.fix, result.needsAction = fix, len(f.sources) == 0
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
