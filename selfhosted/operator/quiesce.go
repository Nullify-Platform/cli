package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The annotations that keep the state from before the restore until it is
// done, so a second run after a failed restore puts the original state back.
const (
	suspendAnnotation  = "nullify.io/suspend-before-restore"
	replicasAnnotation = "nullify.io/replicas-before-restore"
)

// jobOwnerLabel names the release of a task or sandbox Job that the release
// starts. Releases can share a Job namespace.
const jobOwnerLabel = "nullify.io/job-owner"

// pollInterval is the time between two reads of a state that a command waits for.
var pollInterval = 2 * time.Second

// otherSessions names the sessions of clients other than this one on a
// database. PostgreSQL hides the type of a session of another role from a role
// without pg_read_all_stats.
const otherSessions = `SELECT format('%s (pid %s, user %s)', coalesce(nullif(application_name, ''), 'unnamed client'), pid, usename)
FROM pg_stat_activity
WHERE datname = :'database' AND pid <> pg_backend_pid() AND usename IS NOT NULL AND coalesce(backend_type, 'client backend') = 'client backend'
ORDER BY pid;
`

type objectMeta struct {
	Name              string            `json:"name"`
	UID               string            `json:"uid"`
	Labels            map[string]string `json:"labels"`
	Annotations       map[string]string `json:"annotations"`
	CreationTimestamp string            `json:"creationTimestamp,omitempty"`
	DeletionTimestamp string            `json:"deletionTimestamp"`
	OwnerReferences   []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

type jobList struct {
	Items []job `json:"items"`
}

type job struct {
	Metadata objectMeta `json:"metadata"`
	Status   struct {
		Active     int `json:"active"`
		Succeeded  int `json:"succeeded"`
		Failed     int `json:"failed"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"conditions"`
	} `json:"status"`
}

type cronJobList struct {
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			Suspend     bool   `json:"suspend"`
			Schedule    string `json:"schedule"`
			TimeZone    string `json:"timeZone"`
			JobTemplate struct {
				Spec struct {
					ActiveDeadlineSeconds int64 `json:"activeDeadlineSeconds"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
		Status struct {
			Active             []struct{} `json:"active"`
			LastScheduleTime   *time.Time `json:"lastScheduleTime"`
			LastSuccessfulTime *time.Time `json:"lastSuccessfulTime"`
		} `json:"status"`
	} `json:"items"`
}

type deploymentList struct {
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			Replicas int         `json:"replicas"`
			Template podTemplate `json:"template"`
		} `json:"spec"`
	} `json:"items"`
}

// stepRunner runs a named step and records its result.
type stepRunner func(name string, run func() error) error

// replaceData stops everything that writes to the databases, loads the data,
// runs the migrations again with an upgrade and starts everything again. When
// a step before the upgrade fails, the writers stay stopped.
func replaceData(ctx context.Context, k *kube, values *chartValues, o restoreOptions, load func(context.Context) error, step stepRunner) error {
	if err := step(stepQuiesce, func() error {
		existing := values.withoutDatabases(o.missing)
		if err := stopWriters(ctx, k, existing, o.timeout); err != nil {
			return err
		}
		return checkNoForeignSessions(ctx, k, existing)
	}); err != nil {
		return err
	}
	if err := step(stepRestore, func() error {
		if err := load(ctx); err != nil {
			return err
		}
		return resetRuntimeState(ctx, k, values)
	}); err != nil {
		return err
	}
	if err := step(stepUpgrade, func() error { return migrateRestored(ctx, k, values, o) }); err != nil {
		return err
	}
	return step(stepResume, func() error { return resumeWorkloads(ctx, k, o.timeout) })
}

// migrateRestored upgrades the release, so that its migrations run on the
// restored databases.
func migrateRestored(ctx context.Context, k *kube, values *chartValues, o restoreOptions) error {
	if err := deleteMigrations(ctx, k, o.timeout); err != nil {
		return err
	}
	if err := reopenBackfill(ctx, k); err != nil {
		return err
	}
	if err := waitTemporalStarted(ctx, k, values, o.timeout); err != nil {
		return err
	}

	args := append([]string{"upgrade", k.release, o.chart.ref}, o.chart.versionArgs()...)
	args = append(args, "--reset-then-reuse-values")
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: upgrading release %s so the migrations run on the restored databases\n", k.release)
	if err := k.helmWait(ctx, o.timeout, args...); err != nil {
		return fmt.Errorf("upgrade release %s after restore: %w", k.release, err)
	}
	return nil
}

// temporalDatabases are the databases of the backup that Temporal writes:
// the bundled Temporal and an external one both keep their data in
// PostgreSQL.
func temporalDatabases(values *chartValues) []string {
	d := values.Advanced.PostgreSQL.Databases
	var names []string
	for _, database := range values.facts.Databases {
		if database == d.Temporal || database == d.TemporalVisibility {
			names = append(names, database)
		}
	}
	return names
}

// stopWriters suspends the CronJobs, stops the Deployments and the bundled
// Temporal, deletes the running Jobs, waits until their Pods are gone and
// checks that no client uses a Temporal database.
func stopWriters(ctx context.Context, k *kube, values *chartValues, timeout string) error {
	if err := stopWorkloads(ctx, k, values, timeout, bundledTemporal(values, k.release)); err != nil {
		return err
	}
	return checkTemporalStopped(ctx, k, values)
}

// quiesce stops everything of the release that writes to the databases for a
// maintenance window: it suspends the CronJobs, stops the Deployments, deletes
// the unfinished Jobs and waits until their Pods are gone. Temporal keeps
// running. resumeWorkloads undoes it.
func quiesce(ctx context.Context, k *kube, values *chartValues, timeout string) error {
	return stopWorkloads(ctx, k, values, timeout, nil)
}

// resumeWorkloads gives each stopped Deployment its replicas back, waits at
// most timeout for all of them to be ready, and resumes the suspended
// CronJobs.
func resumeWorkloads(ctx context.Context, k *kube, timeout string) error {
	if err := startDeployments(ctx, k, timeout, nil); err != nil {
		return err
	}
	return resumeCronJobs(ctx, k)
}

// stopWorkloads suspends the CronJobs, stops the Deployments and the
// Deployments of temporal, deletes the running Jobs and waits until their Pods
// are gone.
func stopWorkloads(ctx context.Context, k *kube, values *chartValues, timeout string, temporal []string) error {
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return fmt.Errorf("%w: timeout %q: %w", ErrInvalidOption, timeout, err)
	}
	cronJobs, err := suspendCronJobs(ctx, k)
	if err != nil {
		return err
	}
	grace, err := stopDeployments(ctx, k, temporal)
	if err != nil {
		return err
	}
	limit = max(limit, grace)

	workloads := ownedSelector(k.release) + ",nullify.io/workload=true,app.kubernetes.io/component!=toolbox,!cnpg.io/cluster"
	if err := waitPodsGone(ctx, k, workloads+",!batch.kubernetes.io/job-name", limit); err != nil {
		return err
	}
	if len(temporal) > 0 {
		if err := waitPodsGone(ctx, k, ownedSelector(k.release)+",nullify.io/temporal-server=true", limit); err != nil {
			return err
		}
	}

	jobs := k.in(values.jobsNamespace(k.namespace))
	owned := func(j job) bool { return releaseJob(k.release, cronJobs, j) }
	tasks := func(j job) bool { return taskJob(k.release, j) }
	if _, err := deleteUnfinishedJobs(ctx, k, owned); err != nil {
		return err
	}
	if _, err := deleteUnfinishedJobs(ctx, jobs, tasks); err != nil {
		return err
	}
	if err := waitPodsGone(ctx, k, workloads, limit); err != nil {
		return err
	}
	if err := waitPodsGone(ctx, jobs, jobOwnerLabel+"="+k.release, limit); err != nil {
		return err
	}
	if err := checkJobsStopped(ctx, k, owned); err != nil {
		return err
	}
	return checkJobsStopped(ctx, jobs, tasks)
}

// releaseJob reports a Job of the release: one the chart renders, or one that
// a CronJob of the release started, which carries no release label of its own.
func releaseJob(release string, cronJobs []string, j job) bool {
	if j.Metadata.Labels["app.kubernetes.io/instance"] == release && j.Metadata.Labels["app.kubernetes.io/name"] == "nullify" {
		return true
	}
	for _, owner := range j.Metadata.OwnerReferences {
		if owner.Kind == "CronJob" && slices.Contains(cronJobs, owner.Name) {
			return true
		}
	}
	return false
}

// taskJob reports a Job that the running release started for a scan or a task.
func taskJob(release string, j job) bool { return j.Metadata.Labels[jobOwnerLabel] == release }

// previewStoppedJobs prints the unfinished Jobs that a rollback would stop and
// delete now. It says so when this account cannot list them all, and changes nothing.
func previewStoppedJobs(ctx context.Context, k *kube, values *chartValues) error {
	names, err := stoppedJobs(ctx, k, values)
	if err != nil && !refusedByRBAC(err) {
		return err
	}
	if len(names) > 0 {
		_, _ = fmt.Fprintf(k.stdout, "note: these Jobs of the release did not finish, and the rollback stops and deletes them first: %s\n", strings.Join(names, ", "))
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stdout, "note: this account cannot list all Jobs, so the rollback can stop and delete more than this preview names: %v\n", err)
	}
	return nil
}

// stoppedJobs names the unfinished Jobs that stopWorkloads would delete now,
// and counts those of scans and tasks. With an error, it returns what it found
// before.
func stoppedJobs(ctx context.Context, k *kube, values *chartValues) ([]string, error) {
	cronJobs, err := releaseCronJobs(ctx, k)
	if err != nil {
		return nil, err
	}
	var schedules []string
	for _, item := range cronJobs.Items {
		schedules = append(schedules, item.Metadata.Name)
	}
	owned := func(j job) bool { return releaseJob(k.release, schedules, j) }
	names, err := unfinishedJobs(ctx, k, owned)
	if err != nil {
		return nil, err
	}

	jobs := k.in(values.jobsNamespace(k.namespace))
	tasks, err := unfinishedJobs(ctx, jobs, func(j job) bool { return taskJob(k.release, j) && !owned(j) })
	if len(tasks) > 0 {
		names = append(names, fmt.Sprintf("%d of scans and tasks in namespace %s", len(tasks), jobs.namespace))
	}
	return names, err
}

// ownedSelector selects the objects that the chart of the release renders.
func ownedSelector(release string) string {
	return releaseSelector(release) + ",app.kubernetes.io/name=nullify"
}

// checkTemporalStopped fails when a client uses a Temporal database. The
// restore stops the bundled Temporal of the release with the other writers;
// it never stops an external Temporal server.
func checkTemporalStopped(ctx context.Context, k *kube, values *chartValues) error {
	databases := temporalDatabases(values)
	if len(databases) == 0 {
		return nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)
	for _, database := range databases {
		var out strings.Builder
		command := append([]string{"psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "database=" + database}, databaseArgs(values, database)...)
		limited, cancel := context.WithTimeout(ctx, execLimit)
		err := box.exec(limited, strings.NewReader(otherSessions), &out, command...)
		err = execTimeout(ctx, limited, box.pod, err)
		cancel()
		if err != nil {
			return fmt.Errorf("read the sessions of database %s: %w", database, err)
		}
		if sessions := strings.TrimSpace(out.String()); sessions != "" {
			return fmt.Errorf("%w: database %s has open sessions: %s. The restore does not stop the Temporal server at %s. Stop it (scale its frontend, history, matching and worker Deployments to 0, or stop the service) and close every other session, then run the restore again and start Temporal when it asks",
				ErrWritersRunning, database, strings.ReplaceAll(sessions, "\n", ", "), values.facts.TemporalAddress)
		}
	}
	return nil
}

// waitTemporalStarted starts the bundled Temporal of the release, or waits
// until the operator starts an external Temporal server of the restored
// databases: the upgrade that follows needs it.
func waitTemporalStarted(ctx context.Context, k *kube, values *chartValues, timeout string) error {
	if temporal := bundledTemporal(values, k.release); len(temporal) > 0 {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the databases are restored; starting the bundled Temporal\n")
		return startDeployments(ctx, k, timeout, temporal)
	}
	if len(temporalDatabases(values)) == 0 {
		return nil
	}
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return fmt.Errorf("%w: timeout %q: %w", ErrInvalidOption, timeout, err)
	}
	address := values.facts.TemporalAddress
	host, port, err := hostPort(address)
	if err != nil {
		return fmt.Errorf("%w: Temporal address %q: %w", ErrInvalidOption, address, err)
	}
	box, err := startOperatorToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: the databases are restored. Start the Temporal server at %s now; the restore waits for it\n", address)
	deadline := time.Now().Add(limit)
	for {
		_, err := box.output(ctx, "nc", "-z", "-w", "10", host, port)
		if err == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: no TCP connection to Temporal at %s: %w. Stop Temporal and run the same command again: the workloads are stopped, and a repeat keeps the restored databases", ErrTimeout, address, err)
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// pullCredentialsComponent is the component of the CronJob that refreshes the
// image pull Secret. It writes no data, and its credential lasts one hour, so
// it keeps running while the other CronJobs are suspended: the workloads that
// start again after a long backup, restore or maintenance window can still
// pull their images.
const pullCredentialsComponent = "pull-credentials"

// releaseCronJobs lists the CronJobs that a maintenance window suspends.
func releaseCronJobs(ctx context.Context, k *kube) (cronJobList, error) {
	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjobs", "--selector", ownedSelector(k.release)); err != nil {
		return list, fmt.Errorf("list the CronJobs: %w", err)
	}
	kept := list.Items[:0]
	for _, item := range list.Items {
		if item.Metadata.Labels["app.kubernetes.io/component"] != pullCredentialsComponent {
			kept = append(kept, item)
		}
	}
	list.Items = kept
	return list, nil
}

func suspendCronJobs(ctx context.Context, k *kube) ([]string, error) {
	list, err := releaseCronJobs(ctx, k)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, item := range list.Items {
		annotations := map[string]any{}
		if item.Metadata.Annotations[suspendAnnotation] == "" {
			annotations[suspendAnnotation] = strconv.FormatBool(item.Spec.Suspend)
		}
		if err := k.patch(ctx, "cronjob/"+item.Metadata.Name, annotations, map[string]any{"suspend": true}); err != nil {
			return nil, fmt.Errorf("suspend CronJob %s: %w", item.Metadata.Name, err)
		}
		names = append(names, item.Metadata.Name)
	}
	return names, nil
}

func resumeCronJobs(ctx context.Context, k *kube) error {
	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjobs", "--selector", ownedSelector(k.release)); err != nil {
		return fmt.Errorf("list the CronJobs: %w", err)
	}
	for _, item := range list.Items {
		saved := item.Metadata.Annotations[suspendAnnotation]
		if saved == "" {
			continue
		}
		if err := k.patch(ctx, "cronjob/"+item.Metadata.Name, map[string]any{suspendAnnotation: nil}, map[string]any{"suspend": saved == "true"}); err != nil {
			return fmt.Errorf("resume CronJob %s: %w", item.Metadata.Name, err)
		}
	}
	return nil
}

// bundledTemporal lists the Deployments of the bundled Temporal of the
// release. It is empty with an external Temporal.
func bundledTemporal(values *chartValues, release string) []string {
	if !values.temporalBundled() {
		return nil
	}
	names := make([]string, 0, 4)
	for _, role := range []string{"frontend", "history", "matching", "worker"} {
		names = append(names, name(release, "temporal-"+role))
	}
	return names
}

// stopDeployments scales the Nullify Deployments of the release and the
// Deployments of temporal to zero and keeps their replicas in an annotation.
// It returns the longest termination grace period of their Pods.
func stopDeployments(ctx context.Context, k *kube, temporal []string) (time.Duration, error) {
	var list deploymentList
	if err := k.getJSON(ctx, &list, "deployments", "--selector", ownedSelector(k.release)); err != nil {
		return 0, fmt.Errorf("list the Deployments of release %s: %w", k.release, err)
	}
	var grace time.Duration
	for _, item := range list.Items {
		if item.Spec.Template.Metadata.Labels["nullify.io/workload"] != "true" && !slices.Contains(temporal, item.Metadata.Name) {
			continue
		}
		annotations := map[string]any{}
		if item.Metadata.Annotations[replicasAnnotation] == "" {
			annotations[replicasAnnotation] = strconv.Itoa(item.Spec.Replicas)
		}
		if err := k.patch(ctx, "deployment/"+item.Metadata.Name, annotations, map[string]any{"replicas": 0}); err != nil {
			return 0, fmt.Errorf("stop Deployment %s: %w", item.Metadata.Name, err)
		}
		seconds, _ := item.Spec.Template.Spec["terminationGracePeriodSeconds"].(float64)
		grace = max(grace, time.Duration(seconds)*time.Second)
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: stopped %s\n", item.Metadata.Name)
	}
	return grace, nil
}

// hasStoppedDeployments reports whether a stop of the workloads left a
// Deployment of the release without replicas.
func hasStoppedDeployments(ctx context.Context, k *kube) (bool, error) {
	var list deploymentList
	if err := k.getJSON(ctx, &list, "deployments", "--selector", ownedSelector(k.release)); err != nil {
		return false, fmt.Errorf("list the Deployments of release %s: %w", k.release, err)
	}
	for _, item := range list.Items {
		if item.Spec.Replicas == 0 && item.Metadata.Annotations[replicasAnnotation] != "" {
			return true, nil
		}
	}
	return false, nil
}

// hasSuspendedCronJobs reports whether a CronJob of the release waits for
// resumeCronJobs.
func hasSuspendedCronJobs(ctx context.Context, k *kube) (bool, error) {
	var list cronJobList
	if err := k.getJSON(ctx, &list, "cronjobs", "--selector", ownedSelector(k.release)); err != nil {
		return false, fmt.Errorf("list the CronJobs of release %s: %w", k.release, err)
	}
	for _, item := range list.Items {
		if item.Metadata.Annotations[suspendAnnotation] != "" {
			return true, nil
		}
	}
	return false, nil
}

// startDeployments gives each stopped Deployment of only, or each stopped
// Deployment when only is nil, its replicas back. Helm does so only where the
// chart sets replicas, so not with an autoscaler.
func startDeployments(ctx context.Context, k *kube, timeout string, only []string) error {
	since := time.Now()
	var list deploymentList
	if err := k.getJSON(ctx, &list, "deployments", "--selector", ownedSelector(k.release)); err != nil {
		return fmt.Errorf("list the Deployments of release %s: %w", k.release, err)
	}
	var started []waitTarget
	for _, item := range list.Items {
		saved := item.Metadata.Annotations[replicasAnnotation]
		if saved == "" || (only != nil && !slices.Contains(only, item.Metadata.Name)) {
			continue
		}
		replicas, err := strconv.Atoi(saved)
		if err != nil {
			return fmt.Errorf("%w: annotation %s of Deployment %s: %w", ErrCommand, replicasAnnotation, item.Metadata.Name, err)
		}
		if item.Spec.Replicas > 0 {
			replicas = item.Spec.Replicas
		}
		if err := k.patch(ctx, "deployment/"+item.Metadata.Name, map[string]any{replicasAnnotation: nil}, map[string]any{"replicas": replicas}); err != nil {
			return fmt.Errorf("start Deployment %s: %w", item.Metadata.Name, err)
		}
		started = append(started, waitTarget{ref: "deployment/" + item.Metadata.Name})
	}
	return waitRollouts(ctx, k, started, since, timeout)
}

// waitRollouts waits until each workload is ready, and prints the progress.
// timeout is the limit for all the workloads together, not for each. since is
// the start of the change that they get.
func waitRollouts(ctx context.Context, k *kube, workloads []waitTarget, since time.Time, timeout string) error {
	if len(workloads) == 0 {
		return nil
	}
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		return fmt.Errorf("%w: timeout %q: %w", ErrInvalidOption, timeout, err)
	}
	deadline := time.Now().Add(limit)
	watched, stop := watchWorkloads(ctx, k, workloads, deadline)
	defer stop()
	for i, w := range workloads {
		in := k.inNamespaceOf(w)
		wait := timeout
		if i > 0 {
			left := time.Until(deadline).Round(time.Second)
			if left <= 0 {
				return fmt.Errorf("%w: %d workloads, from %s on, were not ready within %s; they start without the CLI: nullify selfhosted health shows them",
					ErrTimeout, len(workloads)-i, w.ref, timeout)
			}
			wait = left.String()
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: waiting for %s to be ready (%d of %d, up to %s)\n", w.ref, i+1, len(workloads), wait)
		if err := waitRollout(watched, in, w, since, deadline, wait); err != nil {
			if cause := context.Cause(watched); errors.Is(cause, ErrPodBlocked) {
				return withFailedPods(ctx, k, workloads, fmt.Errorf("start %s of namespace %s: %w", w.ref, in.namespace, cause))
			}
			return withFailedPods(ctx, k, []waitTarget{w}, fmt.Errorf("start %s of namespace %s: %w", w.ref, in.namespace, err))
		}
	}
	return nil
}

// progressDeadlineError is the text of kubectl rollout status for a Deployment
// that is over its progress deadline.
const progressDeadlineError = "exceeded its progress deadline"

const clockMargin = time.Minute

// waitRollout runs kubectl rollout status for w, which takes at most wait.
// kubectl fails at once for a Deployment that Kubernetes marked as over its
// progress deadline, also when that was before the change that began at since:
// the mark stays until the Deployment makes progress. Then waitRollout goes on
// until deadline.
func waitRollout(ctx context.Context, k *kube, w waitTarget, since, deadline time.Time, wait string) error {
	for told := false; ; told = true {
		_, err := k.kubectlIn(ctx, "rollout", "status", w.ref, "--timeout="+wait)
		if err == nil || !strings.Contains(err.Error(), progressDeadlineError) {
			return err
		}
		failed, readErr := changeMissedDeadline(ctx, k, w, since)
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		if failed {
			return err
		}
		if !told {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s was over its progress deadline, counted from before this change; the CLI gives it until %s to be ready\n", w.ref, deadline.UTC().Format(time.RFC3339))
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
		left := time.Until(deadline).Round(time.Second)
		if left <= 0 {
			return fmt.Errorf("%w: %s was not ready in time: %w", ErrTimeout, w.ref, err)
		}
		wait = left.String()
	}
}

// changeMissedDeadline reports whether the Deployment w is over its progress
// deadline because of the change that began at since. Kubernetes counts the
// deadline from the last progress, and a change of the Pods is progress. So a
// mark that comes sooner than one whole deadline after the change counted time
// from before it. clockMargin allows for a clock of this computer that is ahead
// of the clock of the cluster.
func changeMissedDeadline(ctx context.Context, k *kube, w waitTarget, since time.Time) (bool, error) {
	var deployment struct {
		Spec struct {
			ProgressDeadlineSeconds int `json:"progressDeadlineSeconds"`
		} `json:"spec"`
		Status struct {
			Conditions []struct {
				Type           string    `json:"type"`
				Reason         string    `json:"reason"`
				LastUpdateTime time.Time `json:"lastUpdateTime"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", w.name()); err != nil {
		return false, fmt.Errorf("read since when %s is over its progress deadline: %w", w.ref, err)
	}
	limit := time.Duration(deployment.Spec.ProgressDeadlineSeconds) * time.Second
	for _, c := range deployment.Status.Conditions {
		if c.Type == "Progressing" && c.Reason == "ProgressDeadlineExceeded" {
			return !c.LastUpdateTime.Before(since.Truncate(time.Second).Add(limit - min(clockMargin, limit/2))), nil
		}
	}
	return false, nil
}

// cleanupTimeout returns the limit of the rollout wait in the cleanup after a
// failed or interrupted operation: timeout, at most cleanupRolloutLimit.
func cleanupTimeout(timeout string) string {
	limit, err := time.ParseDuration(timeout)
	if err != nil || limit <= cleanupRolloutLimit {
		return timeout
	}
	return cleanupRolloutLimit.String()
}

// finished reports a Job that completed or failed. A Job with no active Pod
// can still start one.
func (j job) finished() bool {
	for _, condition := range j.Status.Conditions {
		if condition.Status == "True" && (condition.Type == "Complete" || condition.Type == "Failed") {
			return true
		}
	}
	return false
}

// unfinishedJobs names the Jobs of the namespace that match, did not finish
// and are not being deleted.
func unfinishedJobs(ctx context.Context, k *kube, match func(job) bool) ([]string, error) {
	var list jobList
	if err := k.getJSON(ctx, &list, "jobs"); err != nil {
		return nil, fmt.Errorf("list the Jobs of namespace %s: %w", k.namespace, err)
	}
	var names []string
	for _, item := range list.Items {
		if match(item) && !item.finished() && item.Metadata.DeletionTimestamp == "" {
			names = append(names, item.Metadata.Name)
		}
	}
	return names, nil
}

// deleteUnfinishedJobs deletes the Jobs of the namespace that match and did
// not finish, and returns the names of the Jobs that it deleted, also when it
// fails.
func deleteUnfinishedJobs(ctx context.Context, k *kube, match func(job) bool) ([]string, error) {
	names, err := unfinishedJobs(ctx, k, match)
	if err != nil {
		return nil, err
	}
	for i, name := range names {
		if _, err := k.kubectlIn(ctx, "delete", "job", name, "--ignore-not-found", "--wait=false"); err != nil {
			return names[:i], fmt.Errorf("stop Job %s: %w", name, err)
		}
	}
	return names, nil
}

// checkJobsStopped fails when a Job started after the unfinished Jobs were
// deleted.
func checkJobsStopped(ctx context.Context, k *kube, match func(job) bool) error {
	names, err := unfinishedJobs(ctx, k, match)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return fmt.Errorf("%w: Jobs of namespace %s started during the stop: %s", ErrWritersRunning, k.namespace, strings.Join(names, ", "))
	}
	return nil
}

// waitPodsGone waits until no Pod of the selector runs. Pods of finished Jobs
// do not count.
func waitPodsGone(ctx context.Context, k *kube, selector string, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		var pods podList
		if err := k.getJSON(ctx, &pods, "pods", "--selector", selector, "--field-selector", "status.phase!=Succeeded,status.phase!=Failed"); err != nil {
			return fmt.Errorf("list the Pods of %s: %w", selector, err)
		}
		if len(pods.Items) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			var names []string
			for _, p := range pods.Items {
				names = append(names, p.Metadata.Name)
			}
			err := fmt.Errorf("%w: %w: Pods of namespace %s still run: %s", ErrWritersRunning, ErrTimeout, k.namespace, strings.Join(names, ", "))
			return podsOnLostNodes(ctx, k, pods.Items, err)
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// waitJob waits until the Job completes or fails, up to limit. It prints what
// it waits for, and ends early when the Pod of the Job cannot start. A Job can
// also fail at its own deadline before that: the error then has the reason too.
func waitJob(ctx context.Context, k *kube, jobName string, limit time.Duration) error {
	started := time.Now()
	said, looked := started, started.Add(firstLook-blockLook)
	watch := newStartWatch(k, k.stderr, lastingLimit)
	blocked := ""
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: waiting for Job %s (up to %s)\n", jobName, limit.Round(time.Second))
	for {
		var j job
		if err := k.getJSON(ctx, &j, "job", jobName); err != nil {
			return fmt.Errorf("read Job %s: %w", jobName, err)
		}
		for _, condition := range j.Status.Conditions {
			if condition.Status == "True" && condition.Type == "Complete" {
				return nil
			}
			if condition.Status == "True" && condition.Type == "Failed" && condition.Reason == "DeadlineExceeded" && blocked != "" {
				return fmt.Errorf("%w: Job %s failed: %w: %s", ErrCommand, jobName, ErrPodBlocked, blocked)
			}
			if condition.Status == "True" && condition.Type == "Failed" {
				return fmt.Errorf("%w: Job %s failed", ErrCommand, jobName)
			}
		}

		now := time.Now()
		late := now.Sub(started) >= limit
		if late || now.Sub(looked) >= blockLook {
			looked = now
			blocks := jobBlocks(ctx, k, jobName, j.Metadata.UID)
			if err := watch.look(blocks, now); err != nil {
				return fmt.Errorf("job %s: %w", jobName, err)
			}
			blocked = blockText(blocks)
			if late && blocked != "" {
				return fmt.Errorf("%w: Job %s did not end in %s: %w: %s", ErrTimeout, jobName, limit, ErrPodBlocked, blocked)
			}
			if late {
				return fmt.Errorf("%w: Job %s did not end in %s. The Job can still run: %s shows it", ErrTimeout, jobName, limit, k.kubectlHint("get job "+jobName))
			}
		}
		if now.Sub(said) >= progressInterval {
			said = now
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: still waiting for Job %s after %s, up to %s more\n", jobName, now.Sub(started).Round(time.Second), (limit - now.Sub(started)).Round(time.Second))
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// deleteBlockedJob deletes a Job of the CLI whose wait ended because its Pod
// cannot start, so that it does not start later with nobody waiting for it. It
// returns waitErr with what happened to the Job.
func deleteBlockedJob(ctx context.Context, k *kube, jobName string, waitErr error) error {
	if !errors.Is(waitErr, ErrPodBlocked) {
		return waitErr
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if _, err := k.kubectlIn(cleanup, "delete", "job", jobName, "--ignore-not-found", "--cascade=foreground"); err != nil {
		return fmt.Errorf("%w. Job %s still exists and starts when the cause ends: delete it with %s (%w)", waitErr, jobName, k.kubectlHint("delete job "+jobName), err)
	}
	return fmt.Errorf("%w. The CLI deleted Job %s, so it does not start later", waitErr, jobName)
}

func blockText(blocks map[string]podBlock) string {
	for _, name := range slices.Sorted(maps.Keys(blocks)) {
		if blocks[name].reason != "" {
			return name + ": " + blocks[name].reason
		}
	}
	return ""
}

// jobBlocks returns why the Pods of a Job do not start: the cluster refuses
// the Pod, no node accepts it, or an image or a Secret of it is missing. An
// earlier Job of the same name can have left events: the uid tells them apart.
func jobBlocks(ctx context.Context, k *kube, jobName, uid string) map[string]podBlock {
	var pods podList
	if err := k.getJSON(ctx, &pods, "pods", "--selector", "batch.kubernetes.io/job-name="+jobName); err != nil {
		return nil
	}
	blocks := map[string]podBlock{}
	for _, p := range pods.Items {
		blocks[p.Metadata.Name] = blockOf(ctx, k, p)
	}
	if len(pods.Items) > 0 {
		return blocks
	}

	var events struct {
		Items []struct {
			Message string `json:"message"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &events, "events", "--field-selector", "involvedObject.kind=Job,involvedObject.uid="+uid+",reason=FailedCreate"); err != nil || len(events.Items) == 0 {
		return nil
	}
	message := events.Items[len(events.Items)-1].Message
	blocks["of Job "+jobName] = podBlock{reason: "the cluster refuses it: " + truncate(cell(message), 240), refused: refusesForGood(message)}
	return blocks
}

// passingRefusals are in the text of a refusal that can end by itself: a quota is
// free again when other Pods end, and an API server, a webhook or a registry that
// does not answer can start.
var passingRefusals = []string{"exceeded quota", "status unknown for quota", "failed calling webhook", "not yet ready to handle request",
	"timeout", "timed out", "deadline exceeded", "connection refused"}

// refusesForGood reports a refusal of a Pod that another attempt does not
// change.
func refusesForGood(message string) bool {
	if slices.ContainsFunc(passingRefusals, func(text string) bool { return strings.Contains(strings.ToLower(message), text) }) {
		return false
	}
	return strings.Contains(message, "is forbidden") || strings.Contains(message, "denied the request")
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// in returns k for another namespace.
func (k *kube) in(namespace string) *kube {
	other := *k
	other.namespace = namespace
	return &other
}

// patch merges annotations and spec fields into an object of the namespace.
func (k *kube) patch(ctx context.Context, object string, annotations, spec map[string]any) error {
	data, err := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": annotations}, "spec": spec})
	if err != nil {
		return fmt.Errorf("encode patch of %s: %w", object, err)
	}
	_, err = k.kubectlIn(ctx, "patch", object, "--type=merge", "--patch", string(data))
	return err
}

// podsOnLostNodes adds to err the Pods that Kubernetes deletes on a node that
// is not Ready or is gone. Such a Pod stays in Terminating until an operator
// deletes it by force.
func podsOnLostNodes(ctx context.Context, k *kube, pods []pod, err error) error {
	var terminating []pod
	for _, p := range pods {
		if p.Metadata.DeletionTimestamp != nil {
			terminating = append(terminating, p)
		}
	}
	if len(terminating) == 0 {
		return err
	}

	var nodes nodeList
	if readErr := k.getJSON(ctx, &nodes, "nodes"); readErr != nil {
		return fmt.Errorf("%w. Pods are in Terminating, and the CLI could not read the nodes to find Pods on a lost node: %w", err, readErr)
	}
	ready := map[string]bool{}
	for _, n := range nodes.Items {
		ready[n.Metadata.Name] = n.ready()
	}
	var lost []string
	for _, p := range terminating {
		if !ready[p.Spec.NodeName] {
			lost = append(lost, p.Metadata.Name)
		}
	}
	if len(lost) == 0 {
		return err
	}
	return fmt.Errorf("%w. %s %s in Terminating on a node that is not Ready or is gone. When the node is lost, delete %s by force: %s",
		err, strings.Join(lost, ", "), plural(len(lost), "is", "are"), plural(len(lost), "it", "them"), k.kubectlHint("delete pod "+strings.Join(lost, " ")+" --grace-period=0 --force"))
}
