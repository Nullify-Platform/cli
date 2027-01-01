package operator

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// vulnDataImportComponent is the component of the Jobs that import the
// vulnerability data. The first import takes up to an hour or more, so no
// install or upgrade waits for it.
const vulnDataImportComponent = "vulndb-refresh"

// vulnDatabaseComponent is the component of the vuln-database Deployment. Its
// Pods can stay unready while the first vulnerability data import runs.
const vulnDatabaseComponent = "vuln-database"

const (
	temporalFrontendComponent  = "temporal-frontend"
	temporalNamespaceComponent = "temporal-namespace"
)

// vulnDataWaitNote tells the operator what the first import holds back.
const vulnDataWaitNote = "scans wait for the first vulnerability data import; nullify selfhosted vulndata status shows its progress"

// helmWait runs a helm command that changes the release, then waits up to
// timeout for the workloads and the Jobs of the release manifest. helm
// --wait would also wait for vuln-database, which is ready only after the
// first vulnerability data import, and --wait-for-jobs for that import
// itself. So the CLI waits for every workload but vuln-database with kubectl
// rollout status, then for vuln-database until it is ready or the first
// import runs. Before that wait it deletes the Pods that Kubernetes would never
// give the new settings (replaceStuckPods).
//
// Helm 4 applies objects on the server by default and then refuses a field
// that another program changed, such as the suspend of a CronJob that the CLI
// stopped or that stopped itself. helmWait therefore makes it apply them in the
// client, as Helm 3 does, also for a release that Helm 4 installed. Helm 4.0.0
// to 4.0.4 ignore that for the first install of a release, where no other
// program has changed a field yet.
func (k *kube) helmWait(ctx context.Context, timeout string, args ...string) error {
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		limit = 45 * time.Minute
	}
	since := time.Now()
	deadline := since.Add(limit)
	major, _, err := helmMajor(ctx)
	if err != nil {
		return err
	}
	if major > 3 {
		args = append(slices.Clone(args), clientSideApply)
	}
	if err := deleteFailedMigrations(ctx, k); err != nil {
		return err
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchRollout(watchCtx, k, k.stderr, rolloutInterval)
	}()
	defer func() {
		stopWatch()
		<-done
	}()
	if err := k.helmStream(ctx, append(args, "--timeout", timeout)...); err != nil {
		return err
	}

	manifest, err := helmManifest(ctx, k)
	if err != nil {
		return err
	}
	workloads, vulnDatabase, err := releaseWorkloads(manifest)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(workloads, func(w waitTarget) bool { return strings.HasPrefix(w.ref, "statefulset/") }) {
		replaceStuckPods(ctx, k, deadline)
	}
	if err := waitRolloutsUntil(ctx, k, workloads, since, deadline); err != nil {
		return err
	}
	if err := waitReleaseJobs(ctx, k, manifest, deadline); err != nil {
		return err
	}
	if vulnDatabase.ref == "" {
		return nil
	}
	return waitVulnDatabase(ctx, k.inNamespaceOf(vulnDatabase), vulnDatabase.name(), deadline)
}

// waitTarget is an object that the CLI waits for. The chart renders objects
// into more than one namespace.
type waitTarget struct {
	// namespace is empty for the namespace of the release.
	namespace string
	// ref is kind/name.
	ref string
}

func (w waitTarget) name() string {
	_, name, _ := strings.Cut(w.ref, "/")
	return name
}

// inNamespaceOf returns k for the namespace of w.
func (k *kube) inNamespaceOf(w waitTarget) *kube {
	return k.in(firstNonEmpty(w.namespace, k.namespace))
}

// waitRolloutsUntil waits for each workload with waitRollouts until deadline.
func waitRolloutsUntil(ctx context.Context, k *kube, workloads []waitTarget, since, deadline time.Time) error {
	if len(workloads) == 0 {
		return nil
	}
	left := time.Until(deadline).Round(time.Second)
	if left <= 0 {
		return fmt.Errorf("%w: the wait for the workloads of release %s ended before they were checked; nullify selfhosted health shows them", ErrTimeout, k.release)
	}
	return waitRollouts(ctx, k, workloads, since, left.String())
}

// waitReleaseJobs waits until deadline for each Job of the release manifest
// that is not a vulnerability data import. A Job that its
// ttlSecondsAfterFinished removed has finished.
func waitReleaseJobs(ctx context.Context, k *kube, manifest []byte, deadline time.Time) error {
	jobs, err := releaseJobs(manifest)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		in, name := k.inNamespaceOf(job), job.name()
		found, err := in.kubectlIn(ctx, "get", "job", name, "--ignore-not-found", "--output=name")
		if err != nil {
			return fmt.Errorf("read Job %s of namespace %s: %w", name, in.namespace, err)
		}
		if strings.TrimSpace(string(found)) == "" {
			continue
		}
		if err := waitJob(ctx, in, name, time.Until(deadline)); err != nil {
			return fmt.Errorf("%w. nullify selfhosted diagnose shows its Pods", err)
		}
	}
	return nil
}

// waitVulnDatabase waits until the vuln-database Deployment is ready, or
// until only the first vulnerability data import holds it back. Then it
// prints the state of the import and returns: the import can take more than
// an hour, and a failed import does not stop the rest of the release.
func waitVulnDatabase(ctx context.Context, k *kube, deployment string, deadline time.Time) error {
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: waiting for deployment/%s, or for the first vulnerability data import to start\n", deployment)
	var bundleModeChecked, bundleMode bool
	for {
		var list rolloutList
		if err := k.getJSON(ctx, &list, "deployment", "--field-selector", "metadata.name="+deployment); err != nil {
			return fmt.Errorf("read Deployment %s: %w", deployment, err)
		}
		if len(rolloutProblems(list)) == 0 {
			return nil
		}
		if !bundleModeChecked {
			bundleMode = isVulnDataBundleMode(ctx, k)
			bundleModeChecked = true
		}
		pods, err := releasePods(ctx, k)
		if err != nil {
			return fmt.Errorf("list the Pods of release %s: %w", k.release, err)
		}
		now := time.Now()
		state, err := readFirstImportFor(ctx, k, pods, now, bundleMode)
		if err != nil {
			return err
		}
		if progress, ok := vulnDataHold(pods, state, now); ok {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deployment/%s is ready when the first vulnerability data import ends (%s): %s\n", deployment, progress, vulnDataWaitNote)
			return nil
		}
		if !time.Now().Before(deadline) {
			return withFailedPods(ctx, k, []waitTarget{{ref: "deployment/" + deployment}},
				fmt.Errorf("%w: deployment/%s was not ready and no first vulnerability data import ran; nullify selfhosted health shows why", ErrTimeout, deployment))
		}
		if err := sleep(ctx, pollInterval); err != nil {
			return err
		}
	}
}

// vulnDataHold reports whether the vuln-database Pods wait only for the first
// vulnerability data import: the import runs, failed or does not start, and no
// vuln-database Pod crashes or waits on an image, a Secret or the scheduler.
// The text says what the import does.
func vulnDataHold(pods podList, state firstImport, now time.Time) (string, bool) {
	unfinished := state.unfinished(now)
	if unfinished == "" {
		return "", false
	}
	var database podList
	for _, p := range pods.Items {
		if p.Metadata.Labels["app.kubernetes.io/component"] == vulnDatabaseComponent {
			database.Items = append(database.Items, p)
		}
	}
	if len(crashLoops(database)) > 0 || podStartupResult(database, now, "").status == statusFail {
		return "", false
	}
	return unfinished, true
}

// releaseVulnDataHold is vulnDataHold for the release. A Pod or Job list that
// cannot be read reports no import.
func releaseVulnDataHold(ctx context.Context, k *kube) (string, bool) {
	pods, err := releasePods(ctx, k)
	if err != nil {
		return "", false
	}
	now := time.Now()
	state, err := readFirstImportFor(ctx, k, pods, now, isVulnDataBundleMode(ctx, k))
	if err != nil {
		return "", false
	}
	return vulnDataHold(pods, state, now)
}

// releaseWorkloads returns the Deployments, StatefulSets and DaemonSets of a
// manifest without the vuln-database Deployment, and that Deployment.
func releaseWorkloads(manifest []byte) ([]waitTarget, waitTarget, error) {
	objects, err := manifestObjects(manifest, "")
	if err != nil {
		return nil, waitTarget{}, err
	}
	var workloads []waitTarget
	var vulnDatabase waitTarget
	for _, encoded := range objects {
		object, err := decodeManifestObject(encoded)
		if err != nil {
			return nil, waitTarget{}, err
		}
		switch {
		case object.Kind == "Deployment" && object.Metadata.Labels["app.kubernetes.io/component"] == vulnDatabaseComponent:
			vulnDatabase = object.waitTarget()
		case object.Kind == "Deployment" || object.Kind == "StatefulSet" || object.Kind == "DaemonSet":
			workloads = append(workloads, object.waitTarget())
		}
	}
	sortTargets(workloads)
	return workloads, vulnDatabase, nil
}

func sortTargets(workloads []waitTarget) {
	slices.SortFunc(workloads, func(a, b waitTarget) int {
		return cmp.Or(strings.Compare(a.ref, b.ref), strings.Compare(a.namespace, b.namespace))
	})
}

// labeledObject is the kind, namespace, name, labels and replica count of a
// manifest object.
type labeledObject struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Namespace string            `yaml:"namespace"`
		Name      string            `yaml:"name"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Replicas *int `yaml:"replicas"`
	} `yaml:"spec"`
}

func (o labeledObject) waitTarget() waitTarget {
	return waitTarget{namespace: o.Metadata.Namespace, ref: strings.ToLower(o.Kind) + "/" + o.Metadata.Name}
}

func decodeManifestObject(encoded string) (labeledObject, error) {
	var object labeledObject
	if err := yaml.Unmarshal([]byte(encoded), &object); err != nil {
		return object, fmt.Errorf("decode the manifest: %w", err)
	}
	return object, nil
}

// releaseJobs returns the Jobs of a manifest, without the vulnerability data
// imports and without temporal-namespace when temporal-frontend has 0 replicas.
func releaseJobs(manifest []byte) ([]waitTarget, error) {
	objects, err := manifestObjects(manifest, "")
	if err != nil {
		return nil, err
	}
	decoded := make([]labeledObject, 0, len(objects))
	temporalFrontendStopped := false
	for _, encoded := range objects {
		object, err := decodeManifestObject(encoded)
		if err != nil {
			return nil, err
		}
		if object.Kind == "Deployment" &&
			object.Metadata.Labels["app.kubernetes.io/component"] == temporalFrontendComponent &&
			object.Spec.Replicas != nil && *object.Spec.Replicas == 0 {
			temporalFrontendStopped = true
		}
		decoded = append(decoded, object)
	}
	var jobs []waitTarget
	for _, object := range decoded {
		if object.Kind != "Job" {
			continue
		}
		component := object.Metadata.Labels["app.kubernetes.io/component"]
		if component == vulnDataImportComponent {
			continue
		}
		if temporalFrontendStopped && component == temporalNamespaceComponent {
			continue
		}
		jobs = append(jobs, object.waitTarget())
	}
	sortTargets(jobs)
	return jobs, nil
}
