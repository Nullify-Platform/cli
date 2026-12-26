package operator

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// migrateResetRuntime is the schema-runner command that empties the runtime
// tables of a restored database.
const migrateResetRuntime = "reset-runtime"

// resetRuntimeSQL empties the runtime tables that belong to the processes of
// the time of the backup: locks with leases of up to 24 hours, cached
// responses, pending sign-ins and sessions, of which some ended since. It runs before the migrations, so a table
// that the restored schema does not have is not an error.
const resetRuntimeSQL = `SELECT 'TRUNCATE ' || string_agg(c.oid::regclass::text, ', ')
FROM pg_class c
WHERE c.oid IN (to_regclass('runtime_locks'), to_regclass('admin_request_cache'), to_regclass('auth_oidc_login_states'),
    to_regclass('auth_cli_sessions'), to_regclass('auth_session_refresh_tokens'), to_regclass('auth_sessions'))
HAVING count(*) > 0 \gexec
`

// resetRuntimeState empties the runtime tables of the restored app database
// and of the separate runtime server, which can hold locks of the stopped
// workloads. The workloads are stopped: without it, a scan whose lock the backup holds
// waits until the lease of that lock ends.
func resetRuntimeState(ctx context.Context, k *kube, values *chartValues) error {
	database := values.Advanced.PostgreSQL.Databases.App
	if database == "" {
		return nil
	}
	box, err := startToolbox(ctx, k, values)
	if err != nil {
		return err
	}
	defer box.stop(ctx)

	servers := [][]string{databaseArgs(values, database)}
	if runtime := values.runtimeServer(); runtime != "" {
		servers = append(servers, []string{"--dbname=" + database, "--host=" + runtime})
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: removing the old locks and sessions from database %s. Everybody signs in again\n", database)
	for _, server := range servers {
		args := append([]string{"-X", "-q", "-v", "ON_ERROR_STOP=1"}, server...)
		if err := box.psql(ctx, strings.NewReader(resetRuntimeSQL), k.stderr, args...); err != nil {
			return fmt.Errorf("remove the old locks (%s): %w", strings.Join(server, " "), err)
		}
	}
	return nil
}

// allowsRuntimeReset reports whether the runtime state may be reset in the
// state of j: in an open maintenance window, or after a failed upgrade, whose
// workloads can still run.
func allowsRuntimeReset(j *journal) (allowed, failedUpgrade bool) {
	if j == nil {
		return false, false
	}
	failedUpgrade = j.Operation == operationUpgrade && j.resumable()
	return failedUpgrade || j.Operation == operationMaintenance && j.State == journalHeld, failedUpgrade
}

// resetRuntimeAfterProviderRestore runs the schema-runner command on the app
// database and the separate runtime database of the release, in an open
// maintenance window or after a failed upgrade, whose workloads it stops. It is for a database that the tools of the provider
// restored.
func resetRuntimeAfterProviderRestore(ctx context.Context, k *kube, o releaseOptions, apply bool) (string, error) {
	if stop, err := freeForRuntimeReset(ctx, k, o.timeout, apply); err != nil || stop {
		return "", err
	}
	job, err := renderMigrationJob(ctx, k, o, migrateResetRuntime)
	if err != nil {
		return "", err
	}
	values, err := installedRelease(ctx, k)
	if err != nil {
		return "", err
	}
	_, _ = fmt.Fprintln(k.stdout, databaseTarget(k, values))
	if !apply {
		_, _ = fmt.Fprintf(k.stdout, "dry run: would empty the runtime locks, the response cache, the pending sign-ins and the sessions of the databases of release %s. Add --apply in a maintenance window (nullify selfhosted maintenance on --stop-temporal --apply)\n", k.release)
		return job.name, nil
	}

	if _, err := checkNoActiveRun(ctx, k, time.Now()); err != nil {
		return "", err
	}
	j, err := readJournal(ctx, k)
	if err != nil {
		return "", err
	}
	allowed, failedUpgrade := allowsRuntimeReset(j)
	stopped := values.Advanced.Maintenance.Mode == maintenanceStopped
	if !allowed && !stopped {
		return "", fmt.Errorf("%w: the workloads must be stopped, because this removes the locks of running scans. Run nullify selfhosted maintenance on --stop-temporal --apply, then this command again, then nullify selfhosted maintenance off --apply", ErrWritersRunning)
	}
	if err := repairUnderLease(ctx, k, operationResetRuntime, func(ctx context.Context) error {
		if failedUpgrade {
			if err := quiesce(ctx, k, values, cleanupRolloutLimit.String()); err != nil {
				return fmt.Errorf("stop the workloads of the failed upgrade: %w", err)
			}
			if err := deleteMigrations(ctx, k, cleanupRolloutLimit.String()); err != nil {
				return err
			}
		}
		if err := runMigrationJob(ctx, k, job, k.stdout); err != nil {
			return err
		}
		return reopenBackfill(ctx, k)
	}); err != nil {
		return job.name, err
	}
	next := "Start the workloads with nullify selfhosted maintenance off --apply"
	if stopped {
		next = "Start the workloads with " + leaveMode
	}
	if failedUpgrade {
		next = "To end the failed upgrade, run " + j.snapshotRevert(k)
	}
	_, _ = fmt.Fprintln(k.stdout, "the runtime state is reset, and everybody signs in again. "+revokedTokensStep+" "+next)
	return job.name, nil
}

// freeForRuntimeReset marks the helm revision of a killed upgrade failed: helm
// renders no chart, which the reset needs, while the revision is pending. The
// preview cannot go on then, and it reports that.
func freeForRuntimeReset(ctx context.Context, k *kube, timeout string, apply bool) (bool, error) {
	j, err := readJournal(ctx, k)
	if err != nil {
		return false, err
	}
	if _, failedUpgrade := allowsRuntimeReset(j); !failedUpgrade {
		return false, nil
	}
	if apply {
		return false, freeStaleRevision(ctx, k, j, timeout, time.Now())
	}
	p, err := readPendingRevision(ctx, k)
	if err != nil || p == nil {
		return false, err
	}
	_, _ = fmt.Fprintf(k.stdout, "dry run: %s. With --apply, the CLI marks it failed in the record of helm when no helm command can still run, stops the workloads and empties the runtime state. Nothing changed\n", p.describe(k))
	return true, nil
}

// resetRuntimeSteps changes the status steps of a rendered Job into steps
// that reset the runtime state. Only the databases of the tenant migrations
// have runtime tables.
func resetRuntimeSteps(object map[string]any) {
	pod := jobPodSpec(object)
	var steps []any
	for _, list := range []string{"initContainers", "containers"} {
		containers, _ := pod[list].([]any)
		for _, container := range containers {
			c, _ := container.(map[string]any)
			args, _ := c["args"].([]any)
			if len(args) == 3 && args[0] == "--set" && args[1] == "tenant" && args[2] == migrateStatus {
				c["args"] = []any{"--set", "tenant", migrateResetRuntime}
				steps = append(steps, c)
			}
		}
	}
	delete(pod, "initContainers")
	pod["containers"] = steps
}
