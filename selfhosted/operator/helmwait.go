package operator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// vulnDataImportComponent is the component of the Jobs that import the
// vulnerability data. The first import takes up to an hour; vuln-database
// serves while it runs, so no install or upgrade waits for it.
const vulnDataImportComponent = "vulndb-refresh"

// helmWait runs a helm command that changes the release with --wait, then
// waits for the Jobs of the release manifest except the vulnerability data
// import. helm --wait-for-jobs would hold the release until that import
// ends.
func (k *kube) helmWait(ctx context.Context, timeout string, args ...string) error {
	if err := k.helmStream(ctx, append(args, "--wait", "--timeout", timeout)...); err != nil {
		return err
	}
	return waitReleaseJobs(ctx, k, timeout)
}

// waitReleaseJobs waits for each Job of the deployed manifest of the
// release that is not a vulnerability data import. A Job that its
// ttlSecondsAfterFinished removed has finished.
func waitReleaseJobs(ctx context.Context, k *kube, timeout string) error {
	manifest, err := k.helm(ctx, "get", "manifest", k.release)
	if err != nil {
		return fmt.Errorf("read the manifest of release %s: %w", k.release, unreachable(err))
	}
	jobs, err := releaseJobs(manifest)
	if err != nil {
		return err
	}
	limit, err := time.ParseDuration(timeout)
	if err != nil {
		limit = 45 * time.Minute
	}
	deadline := time.Now().Add(limit)
	for _, name := range jobs {
		found, err := k.kubectlIn(ctx, "get", "job", name, "--ignore-not-found", "--output=name")
		if err != nil {
			return fmt.Errorf("read Job %s: %w", name, err)
		}
		if strings.TrimSpace(string(found)) == "" {
			continue
		}
		if err := waitJob(ctx, k, name, time.Until(deadline)); err != nil {
			return fmt.Errorf("%w. nullify selfhosted diagnose shows its Pods", err)
		}
	}
	return nil
}

// releaseJobs returns the names of the Jobs of a manifest, without the
// vulnerability data imports.
func releaseJobs(manifest []byte) ([]string, error) {
	objects, err := manifestObjects(manifest)
	if err != nil {
		return nil, err
	}
	var jobs []string
	for _, encoded := range objects {
		var object struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name   string            `yaml:"name"`
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
		}
		if err := yaml.Unmarshal([]byte(encoded), &object); err != nil {
			return nil, fmt.Errorf("decode the manifest: %w", err)
		}
		if object.Kind == "Job" && object.Metadata.Labels["app.kubernetes.io/component"] != vulnDataImportComponent {
			jobs = append(jobs, object.Metadata.Name)
		}
	}
	sort.Strings(jobs)
	return jobs, nil
}

// vulnDataResult warns while the first vulnerability data import runs:
// dependency findings start after it ends.
func vulnDataResult(pods podList, now time.Time) checkResult {
	sources, started := vulnDataImport(pods)
	if len(sources) == 0 {
		return checkResult{check: "vulnerability data import", status: statusPass, detail: "no import runs"}
	}
	return checkResult{check: "vulnerability data import", status: statusWarn,
		detail: fmt.Sprintf("importing: %v for %s; dependency (SCA) findings start when it ends", sources, now.Sub(started).Round(time.Minute)),
		fix:    "wait; nullify selfhosted logs vulndb-refresh shows the import"}
}
