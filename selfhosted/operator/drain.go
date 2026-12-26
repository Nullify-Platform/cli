package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	buildIDEnv        = "PIPELINEWORKER_TEMPORAL_BUILD_ID"
	deploymentNameEnv = "PIPELINEWORKER_TEMPORAL_DEPLOYMENT_NAME"
	workerSelector    = ",app.kubernetes.io/component=pipelineworker"
)

// workerBuild is a pipeline worker Deployment of one build, with the Temporal
// Worker Deployment version that it serves.
type workerBuild struct {
	deployment     string
	deploymentName string
	buildID        string
}

type workerDeploymentList struct {
	Items []struct {
		Metadata objectMeta `json:"metadata"`
		Spec     struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string `json:"name"`
						Env  []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	} `json:"items"`
}

// oldWorkerBuilds lists the pipeline worker Deployments that the release no
// longer renders: the builds before the current one, which Helm keeps until
// their pinned runs finish. A Deployment without a build id is not versioned
// and is never listed.
func oldWorkerBuilds(list workerDeploymentList, current []string) []workerBuild {
	var builds []workerBuild
	for _, item := range list.Items {
		if slices.Contains(current, item.Metadata.Name) {
			continue
		}
		build := workerBuild{deployment: item.Metadata.Name}
		for _, container := range item.Spec.Template.Spec.Containers {
			for _, env := range container.Env {
				switch env.Name {
				case buildIDEnv:
					build.buildID = env.Value
				case deploymentNameEnv:
					build.deploymentName = env.Value
				}
			}
		}
		if build.buildID != "" && build.deploymentName != "" {
			builds = append(builds, build)
		}
	}
	return builds
}

// renderedDeployments lists the names of the Deployments of a rendered
// manifest.
func renderedDeployments(manifest string) ([]string, error) {
	var names []string
	objects, err := decodeManifest[manifestObject](manifest)
	if err != nil {
		return nil, err
	}
	for _, object := range objects {
		if object.Kind == "Deployment" {
			names = append(names, object.Metadata.Name)
		}
	}
	return names, nil
}

// versionDrained reads the JSON of temporal worker deployment
// describe-version. A version is drained when its drainage status is drained;
// any other status, or none, keeps it.
func versionDrained(out []byte) (bool, error) {
	var version any
	if err := json.Unmarshal(out, &version); err != nil {
		return false, fmt.Errorf("decode temporal worker deployment describe-version: %w", err)
	}
	return isDrained(drainageStatus(version)), nil
}

// isDrained reads a drainage status of the temporal CLI or of the Temporal API.
func isDrained(status string) bool {
	status = strings.ToLower(status)
	return status == "drained" || strings.HasSuffix(status, "_drained")
}

// drainageStatus returns the status of the first drainageInfo object of a
// JSON value.
func drainageStatus(value any) string {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if !strings.EqualFold(key, "drainageInfo") {
				continue
			}
			if info, ok := child.(map[string]any); ok {
				for _, field := range []string{"drainageStatus", "status"} {
					if status, ok := info[field].(string); ok {
						return status
					}
				}
			}
		}
		for _, child := range v {
			if status := drainageStatus(child); status != "" {
				return status
			}
		}
	case []any:
		for _, child := range v {
			if status := drainageStatus(child); status != "" {
				return status
			}
		}
	}
	return ""
}

// drainWorkers deletes the pipeline worker Deployments of old builds whose
// Temporal Worker Deployment version is drained, and reports the others. It
// runs the local temporal CLI: through a port-forward to the bundled
// frontend with the client certificate of the release when the bundled
// Temporal uses mTLS, or at the external address with the TEMPORAL_*
// environment of the operator for TLS and the API key.
func drainWorkers(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "worker builds"
	out, err := helmManifest(ctx, k)
	if errors.Is(err, errNoHelmRecord) {
		r.notChecked(check, errNoHelmRecord.Error()+", so it does not know which build is the current one and deletes none", "")
		return
	}
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	current, err := renderedDeployments(string(out))
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	var list workerDeploymentList
	if err := k.getJSON(ctx, &list, "deployments", "--selector", ownedSelector(k.release)+workerSelector); err != nil {
		r.fail(check, err.Error())
		return
	}
	builds := oldWorkerBuilds(list, current)
	if len(builds) == 0 {
		r.pass(check, "no Deployment of an old build")
		return
	}
	if err := requireTools("temporal"); err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%d old builds; %v", len(builds), err),
			fix: "install the temporal CLI, then run nullify selfhosted doctor --drain-workers again"})
		return
	}

	access, stop, err := temporalAccess(ctx, k, values)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	defer stop()

	for _, build := range builds {
		if interruption(ctx) != nil {
			return
		}
		args := append([]string{"worker", "deployment", "describe-version",
			"--deployment-name", build.deploymentName, "--build-id", build.buildID, "--output", "json"}, access...)
		describe, err := capture(ctx, nil, "temporal worker deployment describe-version", "temporal", args...)
		if err != nil {
			r.fail(check, fmt.Sprintf("Deployment %s (build %s): %v", build.deployment, build.buildID, err))
			continue
		}
		drained, err := versionDrained(describe)
		if err != nil {
			r.fail(check, fmt.Sprintf("Deployment %s: %v", build.deployment, err))
			continue
		}
		if !drained {
			r.add(checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("Deployment %s (build %s) still has pinned runs", build.deployment, build.buildID),
				fix: "run nullify selfhosted doctor --drain-workers again when its runs finish"})
			continue
		}
		if err := repairUnderLease(ctx, k, operationDoctor, func(ctx context.Context) error {
			_, err := k.kubectlIn(ctx, "delete", "deployment", build.deployment, "--ignore-not-found")
			return err
		}); err != nil {
			r.fail(check, fmt.Sprintf("delete Deployment %s: %v", build.deployment, err))
			continue
		}
		r.pass(check, fmt.Sprintf("deleted Deployment %s: build %s is drained", build.deployment, build.buildID))
	}
}

// temporalAccess returns the temporal CLI flags that reach the Temporal of the
// release, and a function that ends the access.
func temporalAccess(ctx context.Context, k *kube, values *chartValues) ([]string, func(), error) {
	flags := func(address string) []string {
		return []string{"--address", address, "--namespace", values.Advanced.Temporal.Namespace}
	}
	if !values.temporalBundled() {
		return flags(values.facts.TemporalAddress), func() {}, nil
	}
	address, stop, err := portForward(ctx, k, "service/"+name(k.release, "temporal-frontend"), "7233")
	if err != nil {
		return nil, nil, err
	}
	tls, cleanup, err := temporalClientTLS(ctx, k, values)
	if err != nil {
		stop()
		return nil, nil, err
	}
	return append(flags(address), tls...), func() { cleanup(); stop() }, nil
}

// warnLostWorkerBuilds names the worker builds of the restored Temporal that have
// runs and no Deployment in this cluster: those runs wait for ever. It says
// nothing for a release without worker versioning, and ends no run.
func warnLostWorkerBuilds(ctx context.Context, k *kube, values *chartValues) {
	lost, err := lostWorkerBuilds(ctx, k, values)
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: WARNING: not known whether restored runs wait for an earlier worker build: %v\n", err)
	case len(lost) > 0:
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: WARNING: the restored Temporal has runs of the worker builds %s, and this cluster has no Deployment of them. These runs do not continue: start their scans and tasks again\n", strings.Join(lost, ", "))
	}
}

func lostWorkerBuilds(ctx context.Context, k *kube, values *chartValues) ([]string, error) {
	var list workerDeploymentList
	if err := k.getJSON(ctx, &list, "deployments", "--selector", ownedSelector(k.release)+workerSelector); err != nil {
		return nil, fmt.Errorf("list the worker Deployments: %w", err)
	}
	builds := oldWorkerBuilds(list, nil)
	if len(builds) == 0 {
		return nil, nil
	}
	if err := requireTools("temporal"); err != nil {
		return nil, err
	}
	access, stop, err := temporalAccess(ctx, k, values)
	if err != nil {
		return nil, err
	}
	defer stop()

	deployment := builds[0].deploymentName
	out, err := capture(ctx, nil, "temporal worker deployment describe", "temporal", append([]string{"worker", "deployment", "describe", "--name", deployment, "--output", "json"}, access...)...)
	if err != nil {
		return nil, fmt.Errorf("read the worker builds of %s: %w", deployment, err)
	}
	return buildsWithoutDeployment(out, builds)
}

// buildsWithoutDeployment reads the JSON of temporal worker deployment describe,
// and returns the builds that are not drained and that builds does not have.
func buildsWithoutDeployment(out []byte, builds []workerBuild) ([]string, error) {
	var deployment struct {
		VersionSummaries []struct {
			BuildID        string `json:"buildID"`
			DrainageStatus string `json:"drainageStatus"`
		} `json:"versionSummaries"`
	}
	if err := json.Unmarshal(out, &deployment); err != nil {
		return nil, fmt.Errorf("decode temporal worker deployment describe: %w", err)
	}
	var lost []string
	for _, version := range deployment.VersionSummaries {
		runs := slices.ContainsFunc(builds, func(b workerBuild) bool { return b.buildID == version.BuildID })
		if !runs && !isDrained(version.DrainageStatus) {
			lost = append(lost, version.BuildID)
		}
	}
	return lost, nil
}

// temporalClientTLS writes the client certificate of the bundled Temporal
// (nullify.temporalTLS) to a private temporary directory and returns the
// temporal CLI flags that use it, and a function that removes the directory.
// It returns no flags when the bundled Temporal has no mTLS.
func temporalClientTLS(ctx context.Context, k *kube, values *chartValues) ([]string, func(), error) {
	tls := values.Advanced.Temporal.Bundled.TLS
	if !tls.Enabled {
		return nil, func() {}, nil
	}
	secretName, certKey, keyKey := name(k.release, "temporal-tls"), "client.crt", "client.key"
	if tls.Certificates == "certManager" {
		secretName, certKey, keyKey = name(k.release, "temporal-client-tls"), "tls.crt", "tls.key"
	}
	_, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return nil, nil, err
	}
	if !found {
		return nil, nil, fmt.Errorf("%w: Secret %s holds the Temporal client certificate", ErrSecretIncomplete, secretName)
	}

	dir, err := os.MkdirTemp("", "nullify-temporal-tls-")
	if err != nil {
		return nil, nil, fmt.Errorf("make a directory for the Temporal client certificate: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	files := map[string]string{certKey: "tls.crt", keyKey: "tls.key", "ca.crt": "ca.crt"}
	for key, file := range files {
		if len(data[key]) == 0 {
			cleanup()
			return nil, nil, fmt.Errorf("%w: Secret %s has no key %s", ErrSecretIncomplete, secretName, key)
		}
		if err := os.WriteFile(filepath.Join(dir, file), data[key], 0o600); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("write the Temporal client certificate: %w", err)
		}
	}
	return []string{
		"--tls",
		"--tls-cert-path", filepath.Join(dir, "tls.crt"),
		"--tls-key-path", filepath.Join(dir, "tls.key"),
		"--tls-ca-path", filepath.Join(dir, "ca.crt"),
		"--tls-server-name", name(k.release, "temporal-frontend") + "." + k.namespace + ".svc",
	}, cleanup, nil
}
