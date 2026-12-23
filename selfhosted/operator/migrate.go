package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// migrationCommandValue is the chart value that selects the schema-runner
// command of the migration Job: up (the default), status or version.
const migrationCommandValue = "advanced.migrations.command"

// Schema-runner commands of the migration Job.
const (
	migrateStatus = "status"
	migrateUp     = "up"
)

// migrationRunLabel marks a migration Job that the CLI starts.
const migrationRunLabel = "nullify.io/migration-run"

// migrationJobLimit is above the activeDeadlineSeconds default of the
// migration Job.
const migrationJobLimit = 45 * time.Minute

// migrationJob is a migration Job that the chart renders with one
// schema-runner command.
type migrationJob struct {
	name     string
	key      string
	manifest []byte
	// accounts are the ServiceAccounts of the chart that the Pod needs.
	accounts map[string]map[string]any
}

// renderMigrationJob renders the migration Job of the chart and values of o
// with the schema-runner command. A status Job gets a name of its own, no
// migration key, no provision step and no record step, so it changes no
// schema and no workload waits for it. An up Job keeps the migration key of the
// chart, so it records the key like the Job that helm runs. When that Job is
// part of the release, the up Job gets a name of its own: helm cannot change
// the Pod of a Job that exists, and the Pod of the CLI differs from the Pod of
// the chart (prepareBeforeHelm).
func renderMigrationJob(ctx context.Context, k *kube, o releaseOptions, command string) (*migrationJob, error) {
	// The chart has no reset-runtime command: its status Job has the same
	// databases and credentials.
	rendered := command
	if command == migrateResetRuntime {
		rendered = migrateStatus
	}
	args := append(o.upgradeArgs(k.release), "--set", migrationCommandValue+"="+rendered)
	plan, err := dryRun(ctx, k, args...)
	if err != nil {
		return nil, err
	}
	if command == migrateStatus {
		plan, err = planForInstalledServer(ctx, k, plan, args)
		if err != nil {
			return nil, err
		}
	}
	object, err := migrationJobObject(plan.objects(), rendered)
	if err != nil {
		return nil, err
	}
	if !runsCommand(object, rendered) {
		return nil, fmt.Errorf("%w: chart %s renders no schema-runner %s step; upgrade the chart first", ErrMigrationUnsupported, firstNonEmpty(plan.Chart.Metadata.Version, o.chart.ref), rendered)
	}

	metadata, _ := object["metadata"].(map[string]any)
	labels, _ := metadata["labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
	}
	key, _ := labels[migrationKeyLabel].(string)
	annotations, _ := metadata["annotations"].(map[string]any)
	hook := annotations["helm.sh/hook"] != nil
	delete(metadata, "annotations")
	labels[migrationRunLabel] = command
	metadata["labels"] = labels

	if command == migrateUp {
		if !hook {
			metadata["name"] = name(k.release, "migrate-up-"+key)
			spec, _ := object["spec"].(map[string]any)
			spec["ttlSecondsAfterFinished"] = 3600
		}
	} else {
		suffix := make([]byte, 3)
		if _, err := rand.Read(suffix); err != nil {
			return nil, fmt.Errorf("name the migration Job: %w", err)
		}
		metadata["name"] = name(k.release, "migrate-"+command+"-"+hex.EncodeToString(suffix))
		delete(labels, migrationKeyLabel)
		readOnlySteps(object)
		if command == migrateResetRuntime {
			resetRuntimeSteps(object)
		}
	}

	accounts, err := prepareBeforeHelm(plan, object)
	if err != nil {
		return nil, fmt.Errorf("prepare the migration Job: %w", err)
	}
	jobName, _ := metadata["name"].(string)
	manifest, err := json.Marshal(object)
	if err != nil {
		return nil, fmt.Errorf("encode migration Job: %w", err)
	}
	return &migrationJob{name: jobName, key: key, manifest: manifest, accounts: accounts}, nil
}

// planForInstalledServer renders the plan again without TLS for the bundled
// PostgreSQL when the upgrade turns TLS on. The status Job runs before the
// upgrade: until then, the server has no TLS and its certificate Secret can
// be missing.
func planForInstalledServer(ctx context.Context, k *kube, plan *helmPlan, args []string) (*helmPlan, error) {
	target, err := decodeValues(plan.merged())
	if err != nil {
		return nil, err
	}
	if !target.bundledPostgresTLS() {
		return plan, nil
	}

	installed, _, err := installedValues(ctx, k)
	if err != nil {
		return nil, err
	}
	if !installed.UsesBundledPostgres() || installed.bundledPostgresTLS() {
		return plan, nil
	}
	return dryRun(ctx, k, append(slices.Clone(args), "--set", "postgresql.internal.tls.enabled=false")...)
}

// migrationJobObject returns the rendered Job that runs the schema-runner
// command. The chart renders a Job of its own for a command other than up
// (templates/migrations-status.yaml): it has no migration key label, and
// the Job with the key still runs up. Older charts run the command in the
// Job with the key. For up, it is always the Job with the key.
func migrationJobObject(manifest, command string) (map[string]any, error) {
	var keyed map[string]any
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object map[string]any
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("decode rendered manifest: %w", err)
		}
		if object["kind"] != "Job" {
			continue
		}
		metadata, _ := object["metadata"].(map[string]any)
		labels, _ := metadata["labels"].(map[string]any)
		switch {
		case labels[migrationKeyLabel] != nil:
			if keyed == nil {
				keyed = object
			}
		case command != migrateUp && runsCommand(object, command):
			return object, nil
		}
	}
	if keyed == nil {
		return nil, fmt.Errorf("%w: the chart renders no migration Job (advanced.migrations.enabled false)", ErrMigrationUnsupported)
	}
	return keyed, nil
}

// jobPodSpec returns the Pod spec of a rendered Job.
func jobPodSpec(object map[string]any) map[string]any {
	spec, _ := object["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)
	pod, _ := template["spec"].(map[string]any)
	return pod
}

// runsCommand reports a Job with a schema-runner step whose last argument is
// the command.
func runsCommand(object map[string]any, command string) bool {
	pod := jobPodSpec(object)
	for _, list := range []string{"initContainers", "containers"} {
		containers, _ := pod[list].([]any)
		for _, container := range containers {
			c, _ := container.(map[string]any)
			args, _ := c["args"].([]any)
			if len(args) > 1 && args[0] == "--set" && args[len(args)-1] == command {
				return true
			}
		}
	}
	return false
}

// readOnlySteps removes the steps of a migration Job that write: provision
// creates roles and databases, record writes the migration key. The last
// schema-runner step becomes the main container.
func readOnlySteps(object map[string]any) {
	pod := jobPodSpec(object)
	initContainers, _ := pod["initContainers"].([]any)
	containers, _ := pod["containers"].([]any)
	keep := func(list []any) []any {
		return slices.DeleteFunc(slices.Clone(list), func(container any) bool {
			c, _ := container.(map[string]any)
			return c["name"] == "provision" || c["name"] == "record"
		})
	}
	initContainers, containers = keep(initContainers), keep(containers)
	if len(containers) == 0 && len(initContainers) > 0 {
		containers = initContainers[len(initContainers)-1:]
		initContainers = initContainers[:len(initContainers)-1]
	}
	pod["initContainers"] = initContainers
	pod["containers"] = containers
	pod["restartPolicy"] = "Never"
	spec, _ := object["spec"].(map[string]any)
	spec["backoffLimit"] = 0
	spec["ttlSecondsAfterFinished"] = 3600
}

// checkNoMigrationRunning fails when a migration Job of the release is
// active. schema-runner holds an instance lock while it migrates; a second
// Job would wait for it.
func checkNoMigrationRunning(ctx context.Context, k *kube) error {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)+",app.kubernetes.io/component=migrate"); err != nil {
		return fmt.Errorf("list the migration Jobs: %w", err)
	}
	for _, j := range jobs.Items {
		if j.Status.Active > 0 && !j.finished() && j.Metadata.DeletionTimestamp == "" {
			return fmt.Errorf("%w: Job %s; wait until it ends (nullify selfhosted logs migrate shows its progress)", ErrMigrationRunning, j.Metadata.Name)
		}
	}
	return nil
}

// runMigrationJob starts the Job, waits until it ends and prints its logs. A
// Job of the same name from an earlier run is deleted first.
func runMigrationJob(ctx context.Context, k *kube, j *migrationJob, out io.Writer) error {
	if err := checkNoMigrationRunning(ctx, k); err != nil {
		return err
	}
	if _, err := k.kubectlIn(ctx, "delete", "job", j.name, "--ignore-not-found", "--cascade=foreground", "--timeout=5m"); err != nil {
		return fmt.Errorf("delete the migration Job of an earlier run: %w", err)
	}
	remove, err := createHookObjects(ctx, k, j.accounts)
	defer remove()
	if err != nil {
		return fmt.Errorf("start migration Job %s: %w", j.name, err)
	}
	if err := k.create(ctx, j.manifest); err != nil {
		return fmt.Errorf("start migration Job %s: %w", j.name, err)
	}
	err = waitJob(ctx, k, j.name, migrationJobLimit)
	if errors.Is(err, ErrPodBlocked) {
		return deleteBlockedJob(ctx, k, j.name, err)
	}
	logsErr := k.kubectlStream(ctx, nil, out, "logs", "job/"+j.name, "--all-containers", "--prefix", "--tail=200")
	if err != nil {
		return errors.Join(err, logsErr)
	}
	return nil
}

// deleteMigrations deletes the migration Jobs of the release, so that the next
// helm upgrade runs the migrations. With a database in the cluster, helm keeps a
// Job that completed, also when the databases are restored after it.
func deleteMigrations(ctx context.Context, k *kube, timeout string) error {
	if _, err := k.kubectlIn(ctx, "delete", "jobs", "--selector", releaseSelector(k.release)+","+migrationKeyLabel, "--cascade=foreground", "--timeout="+timeout); err != nil {
		return fmt.Errorf("delete the migration Job, so that the migrations run again: %w", err)
	}
	return nil
}

// deleteFailedMigrations deletes the migration Jobs of the release that
// failed. With a database in the cluster, the Job is part of the release and
// its name has the migration key: helm would keep the failed Job and not run the
// migrations again, so the same install or upgrade would fail until the
// operator deletes it.
func deleteFailedMigrations(ctx context.Context, k *kube) error {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)+","+migrationKeyLabel); err != nil {
		return fmt.Errorf("read the migration Jobs of an earlier run: %w", err)
	}
	for _, j := range jobs.Items {
		if !j.condition("Failed") {
			continue
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deleting the failed migration Job %s of an earlier run, so that the migrations run again\n", j.Metadata.Name)
		if _, err := k.kubectlIn(ctx, "delete", "job", j.Metadata.Name, "--ignore-not-found", "--cascade=foreground", "--timeout=5m"); err != nil {
			return fmt.Errorf("delete the failed migration Job %s: %w", j.Metadata.Name, err)
		}
	}
	return nil
}

// migratePlan runs the schema-runner status of the chart and values of o and
// prints it: the migrations the chart applies that the databases do not have.
// It changes no schema.
func migratePlan(ctx context.Context, k *kube, o releaseOptions, out io.Writer) error {
	j, err := renderMigrationJob(ctx, k, o, migrateStatus)
	if err != nil {
		return err
	}
	return runMigrationJob(ctx, k, j, out)
}

// migrateApply runs the migrations of the chart and values of o with the
// chart's own Job, as the upgrade hook does, and records the migration key.
func migrateApply(ctx context.Context, k *kube, o releaseOptions, out io.Writer) error {
	j, err := renderMigrationJob(ctx, k, o, migrateUp)
	if err != nil {
		return err
	}
	if err := runMigrationJob(ctx, k, j, out); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "migrations of key %s applied\n", firstNonEmpty(j.key, "unknown"))
	return nil
}

// printHookLogs prints the last logs of the preflight and the migration Jobs
// of the release, for an install or upgrade whose hook failed. It does not wait
// for a cluster that cannot be reached.
func printHookLogs(ctx context.Context, k *kube) {
	ctx = context.WithValue(ctx, reconnectKey{}, nil)
	printJobLogs(ctx, k, "preflight", "preflight Job logs")
	printJobLogs(ctx, k, "migrate", "migration Job logs")
}

func printJobLogs(ctx context.Context, k *kube, component, title string) {
	selector := releaseSelector(k.release) + ",app.kubernetes.io/component=" + component
	out, err := k.kubectlIn(ctx, "logs", "--selector", selector, "--all-containers", "--prefix", "--tail=50", "--ignore-errors")
	if err != nil || len(out) == 0 {
		return
	}
	_, _ = fmt.Fprintln(k.stderr, "nullify selfhosted: "+title)
	_, _ = k.stderr.Write(redactBundleOutput(out))
}
