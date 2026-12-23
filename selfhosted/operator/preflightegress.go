package operator

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const instanceLabel = "app.kubernetes.io/instance"

// preflightRunLabel is the only label that the copied network policies of a
// preflight Pod select.
const preflightRunLabel = "nullify.io/preflight-run"

// plannedEgress puts the preflight Pod under the network policies of the new
// values, and not under those of the installed release: policies only add
// connections, so with both, a connection that the new values close would pass.
// The Pod loses the release label, which the policies of the release select.
// It returns a copy of each policy that would select the Pod, for this Pod only,
// and one that lets the Pod reach the Pods of the release, as the label does.
// Without a policy in the new values, the Pod stays as it is.
func plannedEgress(ctx context.Context, k *kube, manifest string, pod map[string]any) (map[string]map[string]any, error) {
	rendered, err := renderedObjects(manifest)
	if err != nil {
		return nil, err
	}
	var policies []map[string]any
	for _, ref := range sortedKeys(rendered) {
		if object := rendered[ref]; isPolicyOf(object, k.namespace) {
			policies = append(policies, object)
		}
	}
	if len(policies) == 0 {
		return nil, nil
	}
	others, err := policiesOfOthers(ctx, k)
	if err != nil {
		return nil, err
	}

	metadata, _ := pod["metadata"].(map[string]any)
	podLabels, _ := metadata["labels"].(map[string]any)
	run := fmt.Sprint(metadata["name"])
	selected := map[string]any{"matchLabels": map[string]any{preflightRunLabel: run}}

	copies := map[string]map[string]any{}
	add := func(apiVersion, kind any, spec map[string]any) {
		object := fmt.Sprintf("%s-%d", run, len(copies))
		copies[strings.ToLower(fmt.Sprint(kind))+"/"+object] = map[string]any{"apiVersion": apiVersion, "kind": kind, "spec": spec,
			"metadata": map[string]any{"name": object, "labels": secretLabels(k.release)}}
	}
	for _, policy := range append(policies, others...) {
		spec, _ := policy["spec"].(map[string]any)
		field := "podSelector"
		if spec[field] == nil {
			field = "endpointSelector"
		}
		selector, _ := spec[field].(map[string]any)
		if !selects(selector, podLabels) {
			continue
		}
		spec = maps.Clone(spec)
		spec[field] = selected
		add(policy["apiVersion"], policy["kind"], spec)
	}
	if len(copies) == 0 {
		return nil, nil
	}
	add("networking.k8s.io/v1", "NetworkPolicy", map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{instanceLabel: k.release, "app.kubernetes.io/name": "nullify"}},
		"policyTypes": []any{"Ingress"},
		"ingress":     []any{map[string]any{"from": []any{map[string]any{"podSelector": selected}}}},
	})

	podLabels = maps.Clone(podLabels)
	delete(podLabels, instanceLabel)
	podLabels[preflightRunLabel] = run
	metadata["labels"] = podLabels
	return copies, nil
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

// policiesOfOthers returns the NetworkPolicies of the namespace that the
// release does not own, such as one that opens a connection to its Pods.
func policiesOfOthers(ctx context.Context, k *kube) ([]map[string]any, error) {
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "networkpolicies"); err != nil {
		return nil, fmt.Errorf("read the NetworkPolicies of namespace %s: %w", k.namespace, err)
	}
	return slices.DeleteFunc(list.Items, func(policy map[string]any) bool {
		policy["apiVersion"], policy["kind"] = "networking.k8s.io/v1", "NetworkPolicy"
		metadata, _ := policy["metadata"].(map[string]any)
		labels, _ := metadata["labels"].(map[string]any)
		return labels[instanceLabel] == k.release
	}), nil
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
