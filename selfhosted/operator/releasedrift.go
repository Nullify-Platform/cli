package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// DeliveryMode identifies the controller that manages a Kubernetes release.
type DeliveryMode string

const (
	// DeliveryCLI indicates a release managed directly with Helm and the CLI.
	DeliveryCLI DeliveryMode = "cli"
	// DeliveryFlux indicates a release managed by a Flux HelmRelease.
	DeliveryFlux DeliveryMode = "flux"
	// DeliveryArgoCD indicates a release managed by an Argo CD application.
	DeliveryArgoCD DeliveryMode = "argocd"
)

// ReleaseOwner describes the controller that manages a Kubernetes release.
type ReleaseOwner struct {
	Mode      DeliveryMode
	Namespace string
	Name      string
}

// IsGitOps reports whether a GitOps controller manages the release.
func (o ReleaseOwner) IsGitOps() bool {
	return o.Mode == DeliveryFlux || o.Mode == DeliveryArgoCD
}

// String formats the release owner for operator messages.
func (o ReleaseOwner) String() string {
	switch o.Mode {
	case DeliveryFlux:
		return "Flux (HelmRelease " + o.Namespace + "/" + o.Name + ")"
	case DeliveryArgoCD:
		return "Argo CD (application " + o.Name + ")"
	case DeliveryCLI:
		return "Helm"
	default:
		return ""
	}
}

func (o ReleaseOwner) checkMutation(k *kube) error {
	if !o.IsGitOps() {
		return nil
	}
	return fmt.Errorf("%w: %s manages release %s from Git and would undo this change. Change the values or the chart version in the Git repository. Nothing changed", ErrInvalidOption, o, k.release)
}

func (o ReleaseOwner) checkRecovery(ctx context.Context, k *kube) error {
	switch o.Mode {
	case DeliveryFlux:
		var state struct {
			Spec struct {
				Suspend bool `json:"suspend"`
			} `json:"spec"`
		}
		data, err := k.kubectl(ctx, "get", "helmreleases.helm.toolkit.fluxcd.io", o.Name, "--namespace", o.Namespace, "-o", "json")
		if err != nil {
			return fmt.Errorf("read whether %s is suspended: %w. Nothing changed", o, err)
		}
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("decode HelmRelease %s/%s: %w", o.Namespace, o.Name, err)
		}
		if state.Spec.Suspend {
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s is suspended. Before you resume it, set the chart version and the values of the recovered release in the Git repository: Flux applies what Git has\n", o)
			return nil
		}
		return fmt.Errorf("%w: %s manages release %s and would undo this change. Suspend it and run this command again: flux suspend helmrelease %s --namespace %s. Nothing changed", ErrInvalidOption, o, k.release, o.Name, o.Namespace)
	case DeliveryArgoCD:
		return fmt.Errorf("%w: %s manages release %s, and helm knows no such release, so this command cannot change it. Turn off the automatic sync of the application, restore the databases with the tools of your database provider, and set the chart version of the backup in the Git repository. Nothing changed", ErrInvalidOption, o, k.release)
	default:
		return nil
	}
}

type deploymentOwnershipMetadata struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

func releaseOwnerFromMetadata(labels, annotations map[string]string) ReleaseOwner {
	if name := labels["helm.toolkit.fluxcd.io/name"]; name != "" {
		return ReleaseOwner{
			Mode:      DeliveryFlux,
			Namespace: labels["helm.toolkit.fluxcd.io/namespace"],
			Name:      name,
		}
	}
	if tracking := annotations["argocd.argoproj.io/tracking-id"]; tracking != "" {
		application, _, _ := strings.Cut(tracking, ":")
		return ReleaseOwner{
			Mode: DeliveryArgoCD,
			Name: application,
		}
	}
	if application := labels["argocd.argoproj.io/instance"]; application != "" {
		return ReleaseOwner{
			Mode: DeliveryArgoCD,
			Name: application,
		}
	}
	return ReleaseOwner{Mode: DeliveryCLI}
}

func detectReleaseOwner(ctx context.Context, k *kube) ReleaseOwner {
	var list struct {
		Items []struct {
			Metadata deploymentOwnershipMetadata `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "deployment", "--selector", releaseSelector(k.release)); err != nil {
		return ReleaseOwner{Mode: DeliveryCLI}
	}
	for _, item := range list.Items {
		if owner := releaseOwnerFromMetadata(item.Metadata.Labels, item.Metadata.Annotations); owner.IsGitOps() {
			return owner
		}
	}
	return ReleaseOwner{Mode: DeliveryCLI}
}

func missingRelease(ctx context.Context, k *kube, hint string) error {
	if err := detectReleaseOwner(ctx, k).checkMutation(k); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s in namespace %s%s", ErrReleaseMissing, k.release, k.namespace, hint)
}

// noteDroppedValues names the settings of the release that the values files
// of an upgrade leave out: helm then uses the defaults of the chart. It
// prints no value, because a value can be a secret. It stops nothing: helm
// reports files that it cannot read.
func noteDroppedValues(ctx context.Context, k *kube, o releaseOptions) {
	if len(o.values) == 0 {
		return
	}
	raw, err := userValues(ctx, k)
	if err != nil {
		return
	}
	var current map[string]any
	if err := yaml.Unmarshal(raw, &current); err != nil {
		return
	}
	files := o.values
	if o.licenseValues != "" {
		files = append(append([]string{}, files...), o.licenseValues)
	}
	next, err := readValuesFiles(files)
	if err != nil {
		return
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
