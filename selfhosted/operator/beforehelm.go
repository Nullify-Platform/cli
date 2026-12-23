package operator

import (
	"maps"
	"strings"
)

// prepareBeforeHelm changes a Job of the target chart so that it can run before
// helm changes the release. Until then, the cluster has only the objects of the
// installed release, and the names of the target chart can differ. The Pod gets
// no PriorityClass and carries the ConfigMaps of the chart itself. It returns
// the ServiceAccount of the chart that the Pod names, by kind/name, for
// createHookObjects. Secrets are not objects of the chart: secrets init or the
// customer makes them.
func prepareBeforeHelm(plan *helmPlan, job map[string]any) (map[string]map[string]any, error) {
	rendered, err := renderedObjects(plan.objects())
	if err != nil {
		return nil, err
	}
	pod := jobPodSpec(job)
	if pod == nil {
		return nil, nil
	}
	delete(pod, "priorityClassName")

	accounts := map[string]map[string]any{}
	for _, ref := range podReferences(pod) {
		if object := rendered[ref]; object != nil && strings.HasPrefix(ref, "serviceaccount/") {
			accounts[ref] = object
		}
	}

	// A larger file, such as the CA bundle of a cloud, stays a ConfigMap: it is in
	// the installed release, because an upgrade keeps the kind of the database.
	maps.DeleteFunc(rendered, func(ref string, object map[string]any) bool {
		return strings.HasPrefix(ref, "configmap/") && dataSize(object) > maxInlineBytes
	})
	spec, _ := job["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)
	metadata, _ := template["metadata"].(map[string]any)
	if metadata == nil {
		metadata = map[string]any{}
		template["metadata"] = metadata
	}
	return accounts, inlineConfigMaps(rendered, pod, metadata)
}

func dataSize(configMap map[string]any) int {
	size := 0
	data, _ := configMap["data"].(map[string]any)
	for _, content := range data {
		text, _ := content.(string)
		size += len(text)
	}
	return size
}
