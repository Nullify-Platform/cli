package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// chartJob is a Job of the target chart that the CLI starts before helm changes
// the release. Until then, the cluster has only the objects of the installed
// release, and those of the target chart can have other names. So the Job names
// no object that only the target chart makes.
type chartJob struct {
	name     string
	key      string
	manifest []byte
	// objects are the ServiceAccount and the ConfigMaps that the CLI makes for the
	// time of the Job. Secrets are not among them: secrets init or the customer
	// makes them.
	objects []map[string]any
	// run is the value of beforeHelmLabel on objects.
	run string
}

// beforeHelmLabel marks the objects that the CLI makes for a chartJob, so that it
// deletes only those: helm can make a ServiceAccount of the same name.
const beforeHelmLabel = "nullify.io/before-helm"

// newChartJob returns the rendered Job of plan with a Pod that can start before
// helm. A ConfigMap of the chart becomes a copy with a name of its own, because
// the installed release can have other content under the same name.
func newChartJob(ctx context.Context, k *kube, plan *helmPlan, key string, job map[string]any) (*chartJob, error) {
	rendered, err := renderedObjects(plan.objects())
	if err != nil {
		return nil, err
	}
	run, err := randomSuffix()
	if err != nil {
		return nil, fmt.Errorf("name the objects of the Job: %w", err)
	}

	j := &chartJob{name: stringAt(job, "metadata", "name"), key: key, run: run}
	pod := jobPodSpec(job)
	if class, _ := pod["priorityClassName"].(string); rendered["priorityclass/"+class] != nil && !priorityClassExists(ctx, k, class) {
		delete(pod, "priorityClassName")
	}
	if account, _ := pod["serviceAccountName"].(string); rendered["serviceaccount/"+account] != nil {
		out, err := k.kubectlIn(ctx, "get", "serviceaccount", account, "--ignore-not-found", "--output=name")
		if err != nil {
			return nil, fmt.Errorf("read ServiceAccount %s: %w", account, err)
		}
		if strings.TrimSpace(string(out)) == "" {
			j.add(rendered["serviceaccount/"+account], account)
		}
	}
	copies := map[string]bool{}
	for _, source := range configMapSources(pod) {
		object, _ := source["name"].(string)
		if rendered["configmap/"+object] == nil {
			continue
		}
		copied := name(object, run)
		if !copies[copied] {
			copies[copied] = true
			j.add(rendered["configmap/"+object], copied)
		}
		source["name"] = copied
	}

	if j.manifest, err = json.Marshal(job); err != nil {
		return nil, fmt.Errorf("encode Job %s: %w", j.name, err)
	}
	return j, nil
}

// priorityClassExists reports false also when the user cannot read
// PriorityClasses: the Pod starts without its class, but not with a class that
// does not exist.
func priorityClassExists(ctx context.Context, k *kube, class string) bool {
	out, err := k.kubectl(ctx, "get", "priorityclass", class, "--ignore-not-found", "--output=name")
	return err == nil && strings.TrimSpace(string(out)) != ""
}

// configMapSources returns the volume sources of a Pod that name a ConfigMap.
func configMapSources(pod map[string]any) []map[string]any {
	var sources []map[string]any
	add := func(volume any) {
		v, _ := volume.(map[string]any)
		if source, ok := v["configMap"].(map[string]any); ok {
			sources = append(sources, source)
		}
	}
	for _, volume := range anyList(pod["volumes"]) {
		add(volume)
		v, _ := volume.(map[string]any)
		projected, _ := v["projected"].(map[string]any)
		for _, source := range anyList(projected["sources"]) {
			add(source)
		}
	}
	return sources
}

// add adds a copy of a rendered object with the name.
func (j *chartJob) add(rendered map[string]any, objectName string) {
	metadata, _ := rendered["metadata"].(map[string]any)
	labels := map[string]any{beforeHelmLabel: j.run}
	installed, _ := metadata["labels"].(map[string]any)
	for key, value := range installed {
		if key != "app.kubernetes.io/managed-by" {
			labels[key] = value
		}
	}
	annotations := map[string]any{}
	planned, _ := metadata["annotations"].(map[string]any)
	for key, value := range planned {
		if !strings.HasPrefix(key, "helm.sh/") {
			annotations[key] = value
		}
	}

	object := map[string]any{}
	for key, value := range rendered {
		object[key] = value
	}
	object["metadata"] = map[string]any{"name": objectName, "labels": labels, "annotations": annotations}
	j.objects = append(j.objects, object)
}

// createObjects creates the objects of the Job. The returned function deletes
// them.
func (j *chartJob) createObjects(ctx context.Context, k *kube) (func(), error) {
	remove := func() {}
	for i, object := range j.objects {
		data, err := json.Marshal(object)
		if err != nil {
			return remove, fmt.Errorf("encode an object of Job %s: %w", j.name, err)
		}
		if i == 0 {
			remove = func() { j.deleteObjects(ctx, k) }
		}
		if err := k.create(ctx, data); err != nil {
			return remove, fmt.Errorf("create %v %s for Job %s: %w", object["kind"], stringAt(object, "metadata", "name"), j.name, err)
		}
	}
	return remove, nil
}

// jobEndGrace is the time after the deadline of a Job in which Kubernetes records
// its end.
const jobEndGrace = 15 * time.Minute

// jobWaitLimit is how long the CLI waits for a Job with this activeDeadlineSeconds.
func jobWaitLimit(deadlineSeconds int64) time.Duration {
	return time.Duration(deadlineSeconds)*time.Second + jobEndGrace
}

// limit is how long the CLI waits for the Job.
func (j *chartJob) limit() time.Duration {
	var rendered job
	_ = json.Unmarshal(j.manifest, &rendered)
	return jobWaitLimit(rendered.Spec.ActiveDeadlineSeconds)
}

// wait waits until the Job ends and prints its logs. A Pod that cannot go on can
// have steps that ran: their logs are printed before the Job is deleted. A Pod
// that the cluster refuses does not exist, so it has no logs.
func (j *chartJob) wait(ctx context.Context, k *kube, out io.Writer, limit time.Duration) error {
	err := waitJob(ctx, k, j.name, limit)
	if errors.Is(err, ErrPodRefused) {
		return deleteBlockedJob(ctx, k, j.name, err)
	}
	logsErr := k.kubectlStream(ctx, nil, out, "logs", "job/"+j.name, "--all-containers", "--prefix", "--tail=200", "--ignore-errors")
	if errors.Is(err, ErrPodBlocked) {
		return deleteBlockedJob(ctx, k, j.name, err)
	}
	if err != nil {
		return errors.Join(err, logsErr)
	}
	return nil
}

func (j *chartJob) deleteObjects(ctx context.Context, k *kube) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	selector, kinds := beforeHelmLabel+"="+j.run, "serviceaccount,configmap"
	if slices.ContainsFunc(j.objects, func(object map[string]any) bool { return object["kind"] == "NetworkPolicy" }) {
		kinds += ",networkpolicy"
	}
	if _, err := k.kubectlIn(cleanup, "delete", kinds, "--selector", selector, "--ignore-not-found", "--wait=false"); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: the objects of Job %s stay: %v. Delete them with %s\n", j.name, err, k.kubectlHint("delete "+kinds+" --selector "+selector))
	}
}

// backupStamp matches the stamp of a run of the backup CronJob, a folder of <backup bucket>/snapshots/.
var backupStamp = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)

// What the restore Job of the chart prints with advanced.backup.restore.checkOnly.
const (
	latestStamp  = "latest"
	backupMarker = "NULLIFY-BACKUP"
	stampsMarker = "NULLIFY-STAMPS"
)

// stampNeedsHelm tells how to restore a backup of the cluster when helm does not
// know the release: it renders the restore Job.
func stampNeedsHelm(ctx context.Context, k *kube, stamp string) error {
	record, err := k.installRecord(ctx)
	if err != nil {
		return err
	}
	if record != recordFacts {
		return fmt.Errorf("%w: %s in namespace %s", ErrReleaseMissing, k.release, k.namespace)
	}
	return fmt.Errorf("%w: helm does not know release %s, so it cannot render the restore Job. Download the folder snapshots/%s/ of the backup bucket with the tools of the object store, without its folder blob, and use nullify selfhosted restore --from <folder>. Nothing changed",
		ErrInvalidOption, k.release, stamp)
}

// checkStamp reads the backup of a CronJob run in a Job of the cluster, which
// checks its files, its dumps and its buckets against the release and loads
// nothing.
func checkStamp(ctx context.Context, k *kube, chart chartSource, stamp, timeout string) (backupManifest, error) {
	var manifest backupManifest
	line, err := readClusterBackup(ctx, k, chart, stamp, timeout, backupMarker)
	if err != nil {
		return manifest, fmt.Errorf("check backup %s: %w. Nothing was restored", stamp, err)
	}
	if err := json.Unmarshal([]byte(line), &manifest); err != nil {
		return manifest, fmt.Errorf("%w: release.json of backup %s: %w", ErrInvalidBackup, stamp, err)
	}
	return manifest, nil
}

// listStamps returns the stamps of the complete backups in the backup bucket,
// newest first.
func listStamps(ctx context.Context, k *kube, chart chartSource, timeout string) ([]string, error) {
	line, err := readClusterBackup(ctx, k, chart, latestStamp, timeout, stampsMarker)
	if err != nil {
		return nil, fmt.Errorf("list the backups of the cluster: %w", err)
	}
	return strings.Fields(line), nil
}

// readClusterBackup runs the restore Job of the chart as a check, and returns
// what it prints after marker.
func readClusterBackup(ctx context.Context, k *kube, chart chartSource, stamp, timeout, marker string) (string, error) {
	job, err := planStamp(ctx, k, chart, stamp, true)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	if err := runRestoreJob(ctx, k, job, timeout, &out, func() error { return nil }); err != nil {
		_, _ = io.WriteString(k.stderr, out.String())
		return "", err
	}
	if _, err := k.kubectlIn(ctx, "delete", "job", job.name, "--ignore-not-found", "--wait=false"); err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Job %s stays for seven days: %v\n", job.name, err)
	}
	for line := range strings.Lines(out.String()) {
		if _, found, ok := strings.Cut(line, marker); ok {
			return strings.TrimSpace(found), nil
		}
	}
	return "", fmt.Errorf("%w: Job %s printed no %s", ErrCommand, job.name, marker)
}
