package operator

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// nodePoolLabel is the node label of the node pools of the installation
// guides: nullify.io/pool=jobs and nullify.io/pool=sandboxes.
const nodePoolLabel = "nullify.io/pool"

// nodePool is a node pool of the guides, and the values that send its Pods to it.
type nodePool struct {
	// path is the values key that holds nodeSelector and tolerations.
	path string
	// name is the value of the label nodePoolLabel.
	name string
	// taint is the key of the taint of its nodes.
	taint string
	// pods names the Pods of the pool for the operator.
	pods string
}

var nodePools = []nodePool{
	{path: "advanced.jobs", name: "jobs", taint: "nullify.io/jobs", pods: "the task Jobs"},
	{path: "advanced.jobs.sandbox", name: "sandboxes", taint: "nullify.io/sandboxes", pods: "the sandbox Pods"},
}

// selection returns the nodeSelector and tolerations that the values give to
// the Pods of the pool.
func (p nodePool) selection(values *chartValues) (map[string]string, []toleration) {
	if p.name == "jobs" {
		return values.Advanced.Jobs.NodeSelector, values.Advanced.Jobs.Tolerations
	}
	return values.Advanced.Jobs.Sandbox.NodeSelector, values.Advanced.Jobs.Sandbox.Tolerations
}

// nodePoolValues returns the values that send the task Jobs and the sandbox
// Pods to the nodes that carry the labels or the taints of the node pools of
// the guides, and one line for each pool that it sets. It leaves a pool alone
// when the values set its nodeSelector or its tolerations, or when no node
// carries its label or its taint.
func nodePoolValues(values *chartValues, nodes nodeList) (map[string]any, []string) {
	out := map[string]any{}
	var lines []string
	for _, pool := range nodePools {
		selector, tolerations := pool.selection(values)
		if len(selector) > 0 || len(tolerations) > 0 {
			continue
		}
		labelled := 0
		var effects []string
		for _, n := range nodes.Items {
			if n.Metadata.Labels[nodePoolLabel] == pool.name {
				labelled++
			}
			for _, t := range n.Spec.Taints {
				if t.Key == pool.taint && !slices.Contains(effects, t.Effect) {
					effects = append(effects, t.Effect)
				}
			}
		}
		if labelled == 0 && len(effects) == 0 {
			continue
		}
		slices.Sort(effects)

		if labelled > 0 {
			setPath(out, pool.path+".nodeSelector", map[string]any{nodePoolLabel: pool.name})
			lines = append(lines, fmt.Sprintf("Node pool %s: setup sets %s.nodeSelector %s=%s, because %d %s the label: %s run only there.",
				pool.name, pool.path, nodePoolLabel, pool.name, labelled, plural(labelled, "node has", "nodes have"), pool.pods))
		}
		if len(effects) > 0 {
			var list []any
			for _, effect := range effects {
				list = append(list, map[string]any{"key": pool.taint, "operator": "Exists", "effect": effect})
			}
			setPath(out, pool.path+".tolerations", list)
			lines = append(lines, fmt.Sprintf("Node pool %s: setup sets %s.tolerations for the taint %s (%s), because nodes have it: %s may run on them.",
				pool.name, pool.path, pool.taint, strings.Join(effects, ","), pool.pods))
		}
		if labelled == 0 {
			lines = append(lines, fmt.Sprintf("Node pool %s: no node has the label %s=%s, so %s may still run on other nodes. To keep them on the pool, label its nodes "+
				"(kubectl label nodes <node> %s=%s) and run setup again.", pool.name, nodePoolLabel, pool.name, pool.pods, nodePoolLabel, pool.name))
		}
		lines = append(lines, fmt.Sprintf("Node pool %s: to place %s another way, set %s.nodeSelector or %s.tolerations in a values file.", pool.name, pool.pods, pool.path, pool.path))
	}
	if len(lines) == 0 {
		return nil, nil
	}
	return out, lines
}

// nodePoolsResult is the row of the checks when setup cannot list the nodes
// to find the node pools.
func nodePoolsResult(err error) checkResult {
	return checkResult{check: "node pools", status: statusWarn,
		detail: "setup cannot list the nodes, so it sets no node selector or tolerations for the task Jobs and the sandboxes: " + err.Error(),
		fix:    "give your identity list on nodes (kubectl auth can-i list nodes), or set advanced.jobs.nodeSelector and advanced.jobs.tolerations (and those of advanced.jobs.sandbox) in a values file"}
}

// nodePoolsFile writes the values file of nodePoolValues and returns its
// path, or "" when no pool needs values.
func (r *setupRun) nodePoolsFile(ctx context.Context) (string, error) {
	var nodes nodeList
	if err := r.k.getAny(ctx, &nodes, "nodes"); err != nil {
		r.nodePoolsErr = err
		return "", nil
	}
	values, lines := nodePoolValues(r.values, nodes)
	if values == nil {
		return "", nil
	}
	for _, line := range lines {
		r.say("%s", line)
	}
	return r.extraValues("node-pools.yaml", values)
}
