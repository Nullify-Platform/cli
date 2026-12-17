package operator

import (
	"context"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// gitOpsOwner returns the controller that keeps the release as a Git
// repository describes it, or empty. Argo CD renders the chart itself, so
// helm then knows no release.
func gitOpsOwner(ctx context.Context, k *kube) string {
	var list struct {
		Items []struct {
			Metadata struct {
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "deployment", "--selector", releaseSelector(k.release)); err != nil {
		return ""
	}
	for _, item := range list.Items {
		if name := item.Metadata.Labels["helm.toolkit.fluxcd.io/name"]; name != "" {
			return "Flux (HelmRelease " + item.Metadata.Labels["helm.toolkit.fluxcd.io/namespace"] + "/" + name + ")"
		}
		if tracking := item.Metadata.Annotations["argocd.argoproj.io/tracking-id"]; tracking != "" {
			application, _, _ := strings.Cut(tracking, ":")
			return "Argo CD (application " + application + ")"
		}
		if application := item.Metadata.Labels["argocd.argoproj.io/instance"]; application != "" {
			return "Argo CD (application " + application + ")"
		}
	}
	return ""
}

// refuseGitOps refuses a change of a release that Argo CD or Flux manages.
func refuseGitOps(ctx context.Context, k *kube) error {
	owner := gitOpsOwner(ctx, k)
	if owner == "" {
		return nil
	}
	return fmt.Errorf("%w: %s manages release %s from Git and would undo this change. Change the values or the chart version in the Git repository. Nothing changed", ErrInvalidOption, owner, k.release)
}

// missingRelease explains why helm has no release.
func missingRelease(ctx context.Context, k *kube, hint string) error {
	if err := refuseGitOps(ctx, k); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s in namespace %s%s", ErrReleaseMissing, k.release, k.namespace, hint)
}

// noteDroppedValues names the settings of the release that the values files
// of an upgrade leave out: helm then uses the defaults of the chart. It
// prints no value, because a value can be a secret.
func noteDroppedValues(ctx context.Context, k *kube, o releaseOptions) error {
	if len(o.values) == 0 {
		return nil
	}
	raw, err := userValues(ctx, k)
	if err != nil {
		return err
	}
	var current map[string]any
	if err := yaml.Unmarshal(raw, &current); err != nil {
		return fmt.Errorf("decode the values of release %s: %w", k.release, err)
	}
	files := o.values
	if o.licenseValues != "" {
		files = append(append([]string{}, files...), o.licenseValues)
	}
	next, err := readValuesFiles(files)
	if err != nil {
		return err
	}

	var dropped []string
	for _, path := range diffValues("", current, next) {
		if _, kept := valuesAt(next, path); !kept {
			dropped = append(dropped, path)
		}
	}
	if len(dropped) > 0 {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: NOTE: your values files leave out settings that release %s has now, so they go back to the defaults of the chart: %s\n", k.release, strings.Join(dropped, ", "))
	}
	return nil
}

// noteUnscheduledPods names the Pods that no node accepts before a change
// starts: new Pods need more room, so the change can wait for the same
// reason. It stops nothing.
func noteUnscheduledPods(ctx context.Context, k *kube, values *chartValues) {
	namespaces := []string{k.namespace}
	if jobs := values.jobsNamespace(k.namespace); jobs != k.namespace {
		namespaces = append(namespaces, jobs)
	}
	var waiting []string
	for _, namespace := range namespaces {
		var pods podList
		if err := k.in(namespace).getJSON(ctx, &pods, "pods"); err != nil {
			continue
		}
		for _, p := range pods.Items {
			if message := unschedulable(p); message != "" {
				waiting = append(waiting, fmt.Sprintf("%s/%s (%s)", namespace, p.Metadata.Name, truncate(cell(message), 160)))
			}
		}
	}
	if len(waiting) > 0 {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: WARNING: no node accepts these Pods now, and the new Pods of this change can wait for the same reason: %s. Add nodes or free CPU and memory first\n", strings.Join(waiting, "; "))
	}
}

// unschedulable returns the message of the scheduler for a Pod that no node
// accepts, or empty.
func unschedulable(p pod) string {
	for _, condition := range p.Status.Conditions {
		if condition.Type == "PodScheduled" && condition.Status == "False" && condition.Reason == "Unschedulable" {
			return condition.Message
		}
	}
	return ""
}
