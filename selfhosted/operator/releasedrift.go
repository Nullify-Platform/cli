package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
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
	// DeliveryRendered indicates a release that helm does not know and that names no owner.
	DeliveryRendered DeliveryMode = "rendered"
)

// ReleaseOwner describes the controller that manages a Kubernetes release.
type ReleaseOwner struct {
	Mode      DeliveryMode
	Namespace string
	Name      string
}

// IsGitOps reports whether a GitOps controller manages the release.
func (o ReleaseOwner) IsGitOps() bool {
	return o.Mode == DeliveryFlux || o.Mode == DeliveryArgoCD || o.Mode == DeliveryRendered
}

// String formats the release owner for operator messages.
func (o ReleaseOwner) String() string {
	switch o.Mode {
	case DeliveryFlux:
		return "Flux (HelmRelease " + o.Namespace + "/" + o.Name + ")"
	case DeliveryArgoCD:
		return "Argo CD (application " + o.Name + ")"
	case DeliveryRendered:
		return "a tool that renders the chart, such as Argo CD,"
	case DeliveryCLI:
		return "Helm"
	default:
		return ""
	}
}

// refusedByGitOps matches the commands that refuse a release of a GitOps controller.
var refusedByGitOps = regexp.MustCompile(`selfhosted (upgrade|config (set|unset))\b`)

// reviseFix replaces a fix that the CLI refuses for the release with the change in Git.
func (o ReleaseOwner) reviseFix(result checkResult) checkResult {
	if o.IsGitOps() && refusedByGitOps.MatchString(result.fix) {
		result.fix = "change the values or the chart version in the Git repository of the release, then sync it"
	}
	return result
}

func (o ReleaseOwner) checkMutation(k *kube) error {
	if !o.IsGitOps() {
		return nil
	}
	return fmt.Errorf("%w: %s manages release %s from Git and would undo this change. Change the values or the chart version in the Git repository. Nothing changed", ErrInvalidOption, o, k.release)
}

// recoveryPurpose is why a command changes what a GitOps controller manages.
type recoveryPurpose string

const (
	recoverRestore     recoveryPurpose = "restore"
	recoverRollback    recoveryPurpose = "rollback"
	recoverMaintenance recoveryPurpose = "maintenance"
	recoverUninstall   recoveryPurpose = "uninstall"
)

// syncOffFlag confirms that the automatic sync of the release is off.
const syncOffFlag = "sync-off"

const syncOffUsage = "for a release that Argo CD or another tool rendered, say that its automatic sync is off, when the CLI cannot read that in this cluster"

// checkRecovery fails when the controller of the release would undo what a
// command for purpose changes in the cluster. syncOff is the word of the operator
// that nothing syncs the release now.
func (o ReleaseOwner) checkRecovery(ctx context.Context, k *kube, purpose recoveryPurpose, syncOff bool) error {
	switch o.Mode {
	case DeliveryFlux:
		return o.checkFluxSuspended(ctx, k, purpose)
	case DeliveryArgoCD, DeliveryRendered:
		return o.checkSyncOff(ctx, k, purpose, syncOff)
	default:
		return nil
	}
}

func (o ReleaseOwner) checkFluxSuspended(ctx context.Context, k *kube, purpose recoveryPurpose) error {
	var state struct {
		Spec struct {
			Suspend bool `json:"suspend"`
		} `json:"spec"`
	}
	data, err := k.kubectl(ctx, "get", "helmreleases.helm.toolkit.fluxcd.io", o.Name, "--namespace", o.Namespace, "-o", "json")
	if purpose == recoverUninstall {
		if err != nil && strings.Contains(err.Error(), "NotFound") {
			return nil
		}
		return fmt.Errorf("%w: %s manages release %s and would install it again. Delete the HelmRelease in the Git repository first: Flux then uninstalls the release. After that, run nullify selfhosted uninstall --purge to delete what it keeps. Nothing changed", ErrInvalidOption, o, k.release)
	}
	if err != nil {
		return fmt.Errorf("read whether %s is suspended: %w. Nothing changed", o, err)
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("decode HelmRelease %s/%s: %w", o.Namespace, o.Name, err)
	}
	if !state.Spec.Suspend {
		return fmt.Errorf("%w: %s manages release %s and would undo this change. Suspend it and run this command again: flux suspend helmrelease %s --namespace %s. Nothing changed", ErrInvalidOption, o, k.release, o.Name, o.Namespace)
	}
	if purpose != recoverMaintenance {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: %s is suspended. Before you resume it, set the chart version and the values of the recovered release in the Git repository: Flux applies what Git has\n", o)
	}
	return nil
}

func (o ReleaseOwner) checkSyncOff(ctx context.Context, k *kube, purpose recoveryPurpose, syncOff bool) error {
	switch purpose {
	case recoverUninstall:
		return fmt.Errorf("%w: %s manages release %s from Git and would make it again. Delete the application first. After that, run nullify selfhosted uninstall --purge to delete what it keeps. Nothing changed", ErrInvalidOption, o, k.release)
	case recoverRollback:
		return fmt.Errorf("%w: %s manages release %s, and helm has no revision of it to roll back to. Turn off the automatic sync of the application, run nullify selfhosted restore --from <backup folder>, and set the chart version of the backup in the Git repository. Nothing changed", ErrInvalidOption, o, k.release)
	}
	if syncOff {
		return nil
	}

	automated, err := o.syncsByItself(ctx, k)
	if err != nil {
		return fmt.Errorf("%w: %s manages release %s and undoes this change when it syncs, and the CLI cannot read whether it syncs by itself: %w. Turn off the automatic sync of the application, then add --%s to this command. Nothing changed",
			ErrInvalidOption, o, k.release, err, syncOffFlag)
	}
	if automated {
		return fmt.Errorf("%w: %s manages release %s and would undo this change. Turn off the automatic sync of the application (spec.syncPolicy.automated) and run this command again. Nothing changed", ErrInvalidOption, o, k.release)
	}
	return nil
}

var errApplicationNotFound = errors.New("this cluster has no such Argo CD application")

// syncsByItself reports whether the Argo CD application of the release has an
// automatic sync. Argo CD puts the namespace of an application that is not in its
// own namespace before the name.
func (o ReleaseOwner) syncsByItself(ctx context.Context, k *kube) (bool, error) {
	if o.Name == "" {
		return false, errApplicationNotFound
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
			Spec struct {
				SyncPolicy struct {
					Automated *struct {
						Enabled *bool `json:"enabled"`
					} `json:"automated"`
				} `json:"syncPolicy"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.getAny(ctx, &list, "applications.argoproj.io", "--all-namespaces"); err != nil {
		return false, err
	}
	found := false
	for _, application := range list.Items {
		if application.Metadata.Name != o.Name && application.Metadata.Namespace+"_"+application.Metadata.Name != o.Name {
			continue
		}
		found = true
		if automated := application.Spec.SyncPolicy.Automated; automated != nil && (automated.Enabled == nil || *automated.Enabled) {
			return true, nil
		}
	}
	if !found {
		return false, errApplicationNotFound
	}
	return false, nil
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

// detectReleaseOwner finds the controller that manages the release. An error
// means that the owner is not known, so a command that changes the release stops.
func detectReleaseOwner(ctx context.Context, k *kube) (ReleaseOwner, error) {
	var list struct {
		Items []struct {
			Metadata deploymentOwnershipMetadata `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "deployment", "--selector", releaseSelector(k.release)); err != nil {
		return ReleaseOwner{}, fmt.Errorf("find out what manages release %s: %w. Nothing changed", k.release, unreachable(err))
	}
	for _, item := range list.Items {
		if owner := releaseOwnerFromMetadata(item.Metadata.Labels, item.Metadata.Annotations); owner.IsGitOps() {
			return owner, nil
		}
	}

	record, err := k.installRecord(ctx)
	if err != nil {
		return ReleaseOwner{}, fmt.Errorf("find out what manages release %s: %w. Nothing changed", k.release, err)
	}
	if record == recordFacts {
		return ReleaseOwner{Mode: DeliveryRendered}, nil
	}
	return ReleaseOwner{Mode: DeliveryCLI}, nil
}

// refuseGitOpsChange fails when a GitOps controller manages the release, or when
// that is not known.
func refuseGitOpsChange(ctx context.Context, k *kube) error {
	owner, err := detectReleaseOwner(ctx, k)
	if err != nil {
		return err
	}
	return owner.checkMutation(k)
}

// refuseGitOpsRecovery fails when a GitOps controller would undo what a command for
// purpose changes, or when that is not known.
func refuseGitOpsRecovery(ctx context.Context, k *kube, purpose recoveryPurpose, syncOff bool) error {
	owner, err := detectReleaseOwner(ctx, k)
	if err != nil {
		return err
	}
	return owner.checkRecovery(ctx, k, purpose, syncOff)
}

// missingRelease returns the error of a command that needs a revision of helm.
func missingRelease(ctx context.Context, k *kube, hint string) error {
	owner, err := detectReleaseOwner(ctx, k)
	if owner.IsGitOps() {
		return owner.checkMutation(k)
	}
	missing := fmt.Errorf("%w: %s in namespace %s%s", ErrReleaseMissing, k.release, k.namespace, hint)
	if err != nil {
		return fmt.Errorf("%w. The CLI cannot tell whether another tool manages it: %w", missing, err)
	}
	return missing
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
