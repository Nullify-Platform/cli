package operator

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	instanceLabel = "app.kubernetes.io/instance"
	// preflightRunLabel is the label of the preflight Pod that the copies of the
	// network policies select.
	preflightRunLabel = "nullify.io/preflight-run"
	// preflightEgress is the component label of the copies.
	preflightEgress = "preflight-egress"
	// endedPreflight is older than each preflight Pod can be.
	endedPreflight = time.Hour
)

// preflightPolicies are the network policies of a preflight Pod.
type preflightPolicies struct {
	run string
	// copies are the objects to create, by kind/name.
	copies map[string]map[string]any
	// hookDiffers is true when the preflight Job of the chart runs under other
	// policies than the Pod: helm starts it before it changes the policies of the
	// installed release.
	hookDiffers bool
	// installedEgress is the egress of the installed release for the Pod, as JSON.
	installedEgress string
}

// plannedEgress puts the preflight Pod under the network policies of the new
// values, and not under those of the installed release: policies only add
// connections, so with both, a connection that the new values close would pass.
// The Pod loses the release label, which the policies of the release select. It
// gets a copy, for this Pod only, of each policy of the chart and of its hooks
// that would select it. In an upgrade, one more policy lets it reach the Pods
// that accept the Pods of the release. Without a policy in the new values, the
// Pod stays as it is.
func plannedEgress(ctx context.Context, k *kube, values *chartValues, pod map[string]any, upgrade bool) (preflightPolicies, error) {
	var none preflightPolicies
	metadata, _ := pod["metadata"].(map[string]any)
	podLabels, _ := metadata["labels"].(map[string]any)
	planned, err := selectingPolicies(values.manifest, k.namespace, podLabels)
	if err != nil {
		return none, err
	}
	hooks, err := selectingPolicies(values.hooks, k.namespace, podLabels)
	if err != nil {
		return none, err
	}
	planned = append(planned, hooks...)
	if len(planned) == 0 {
		return none, nil
	}
	installed, others, err := namespacePolicies(ctx, k, podLabels)
	if err != nil {
		return none, err
	}

	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return none, fmt.Errorf("name the network policies of the preflight Pod: %w", err)
	}
	before := egressRules(installed)
	result := preflightPolicies{run: hex.EncodeToString(suffix), copies: map[string]map[string]any{},
		hookDiffers:     upgrade && len(hooks) == 0 && !maps.Equal(egressRules(planned), before),
		installedEgress: fmt.Sprint(before)}
	selected := map[string]any{"matchLabels": map[string]any{preflightRunLabel: result.run}}
	add := func(policy, spec map[string]any) {
		object := fmt.Sprintf("nullify-%s-%s-%d", preflightEgress, result.run, len(result.copies))
		labels, annotations := secretMetadata(k.release)
		labels["app.kubernetes.io/component"] = preflightEgress
		result.copies[strings.ToLower(fmt.Sprint(policy["kind"]))+"/"+object] = map[string]any{"apiVersion": policy["apiVersion"], "kind": policy["kind"],
			"metadata": map[string]any{"name": object, "labels": labels, "annotations": annotations}, "spec": spec}
	}
	for _, policy := range slices.Concat(planned, others) {
		spec, _ := policy["spec"].(map[string]any)
		spec = maps.Clone(spec)
		spec[selectorField(spec)] = selected
		add(policy, spec)
	}
	for _, policy := range planned {
		spec, _ := policy["spec"].(map[string]any)
		if upgrade && spec["ingress"] != nil && policy["kind"] == "NetworkPolicy" {
			add(policy, map[string]any{"podSelector": spec["podSelector"], "policyTypes": []any{"Ingress"},
				"ingress": []any{map[string]any{"from": []any{map[string]any{"podSelector": selected}}}}})
		}
	}

	podLabels = maps.Clone(podLabels)
	delete(podLabels, instanceLabel)
	podLabels[preflightRunLabel] = result.run
	metadata["labels"] = podLabels
	return result, nil
}

// underInstalledPolicies moves the preflight Pod from its copies to the policies
// of the installed release.
func (p preflightPolicies) underInstalledPolicies(ctx context.Context, k *kube, pod string) error {
	_, err := k.kubectlIn(ctx, "label", "pod", pod, "--overwrite", instanceLabel+"="+k.release, preflightRunLabel+"-")
	return err
}

// deleteEnded deletes the copies of runs that a kill ended, of
// the kinds that this run creates. A failure is only a warning: a copy allows
// connections only for the Pod of its run.
func (p preflightPolicies) deleteEnded(ctx context.Context, k *kube, now time.Time) {
	kinds := map[string]bool{}
	for ref := range p.copies {
		kind, _, _ := strings.Cut(ref, "/")
		kinds[kind] = true
	}
	for _, kind := range sortedKeys(kinds) {
		deleteEndedPolicies(ctx, k, kind, now)
	}
}

func deleteEndedPolicies(ctx context.Context, k *kube, kind string, now time.Time) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string    `json:"name"`
				CreationTimestamp time.Time `json:"creationTimestamp"`
			} `json:"metadata"`
		} `json:"items"`
	}
	selector := ownedSelector(k.release) + ",app.kubernetes.io/component=" + preflightEgress
	err := k.getJSON(ctx, &list, kind, "--selector", selector)
	for _, policy := range list.Items {
		if now.Sub(policy.Metadata.CreationTimestamp) < endedPreflight {
			continue
		}
		_, deleteErr := k.kubectlIn(ctx, "delete", kind, policy.Metadata.Name, "--ignore-not-found", "--wait=false")
		err = cmp.Or(err, deleteErr)
	}
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "WARNING: the network policies of ended preflight runs are not deleted: %v\n", err)
	}
}

// selectingPolicies returns the network policies of a rendered chart that
// select a Pod of namespace with labels.
func selectingPolicies(manifest, namespace string, labels map[string]any) ([]map[string]any, error) {
	rendered, err := renderedObjects(manifest)
	if err != nil {
		return nil, err
	}
	var policies []map[string]any
	for _, ref := range sortedKeys(rendered) {
		if object := rendered[ref]; isPolicyOf(object, namespace) && policySelects(object, labels) {
			policies = append(policies, object)
		}
	}
	return policies, nil
}

func selectorField(spec map[string]any) string {
	if spec["endpointSelector"] != nil {
		return "endpointSelector"
	}
	return "podSelector"
}

func policySelects(policy, labels map[string]any) bool {
	spec, _ := policy["spec"].(map[string]any)
	selector, _ := spec[selectorField(spec)].(map[string]any)
	return selects(selector, labels)
}

// egressRules returns the egress of each policy as JSON, in which the numbers
// of a rendered chart and of the cluster are equal. A default that the cluster
// adds, or a Cilium policy, counts as a difference: the checks then run twice.
func egressRules(policies []map[string]any) map[string]string {
	rules := map[string]string{}
	for _, policy := range policies {
		metadata, _ := policy["metadata"].(map[string]any)
		spec, _ := policy["spec"].(map[string]any)
		egress, _ := json.Marshal(spec["egress"])
		rules[fmt.Sprint(policy["kind"], metadata["name"])] = string(egress)
	}
	return rules
}

// isPolicyOf reports whether object is a network policy of namespace.
func isPolicyOf(object map[string]any, namespace string) bool {
	if kind := object["kind"]; kind != "NetworkPolicy" && kind != "CiliumNetworkPolicy" {
		return false
	}
	metadata, _ := object["metadata"].(map[string]any)
	in, _ := metadata["namespace"].(string)
	return in == "" || in == namespace
}

// namespacePolicies returns the NetworkPolicies of the namespace that select a
// Pod with labels: those of the release, also of a hook of its last upgrade, and
// those of others, such as one that opens a connection for the Pods of the
// release.
func namespacePolicies(ctx context.Context, k *kube, labels map[string]any) (installed, others []map[string]any, err error) {
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "networkpolicies"); err != nil {
		return nil, nil, fmt.Errorf("read the NetworkPolicies of namespace %s: %w", k.namespace, err)
	}
	for _, policy := range list.Items {
		policy["apiVersion"], policy["kind"] = "networking.k8s.io/v1", "NetworkPolicy"
		if !policySelects(policy, labels) {
			continue
		}
		metadata, _ := policy["metadata"].(map[string]any)
		annotations, _ := metadata["annotations"].(map[string]any)
		ofRelease, _ := metadata["labels"].(map[string]any)
		leftHook := annotations["helm.sh/hook"] != nil && ofRelease[instanceLabel] == k.release
		if annotations["meta.helm.sh/release-name"] == k.release || leftHook {
			installed = append(installed, policy)
		} else {
			others = append(others, policy)
		}
	}
	return installed, others, nil
}

// selects reports whether a label selector selects a Pod with labels.
func selects(selector, labels map[string]any) bool {
	wanted, _ := selector["matchLabels"].(map[string]any)
	for key, value := range wanted {
		if labels[key] != value {
			return false
		}
	}
	for _, item := range anyList(selector["matchExpressions"]) {
		expression, _ := item.(map[string]any)
		key, _ := expression["key"].(string)
		value, found := labels[key]
		listed := slices.Contains(anyList(expression["values"]), value)
		matches := map[any]bool{"In": found && listed, "NotIn": !listed, "Exists": found, "DoesNotExist": !found}
		if !matches[expression["operator"]] {
			return false
		}
	}
	return true
}
