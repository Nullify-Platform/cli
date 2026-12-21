package operator

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func poolNode(labels map[string]string, taints ...taint) node {
	var n node
	n.Metadata.Labels = labels
	n.Spec.Taints = taints
	return n
}

func TestNodePoolValues(t *testing.T) {
	jobsTaint := taint{Key: "nullify.io/jobs", Effect: "NoSchedule"}
	sandboxTaint := taint{Key: "nullify.io/sandboxes", Value: "true", Effect: "NoSchedule"}
	jobsValues := map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "jobs"},
		"tolerations": []any{map[string]any{"key": "nullify.io/jobs", "operator": "Exists", "effect": "NoSchedule"}}}
	sandboxValues := map[string]any{"nodeSelector": map[string]any{"nullify.io/pool": "sandboxes"},
		"tolerations": []any{map[string]any{"key": "nullify.io/sandboxes", "operator": "Exists", "effect": "NoSchedule"}}}
	withJobsSelector := &chartValues{}
	withJobsSelector.Advanced.Jobs.NodeSelector = map[string]string{"pool": "scanners"}

	tests := []struct {
		name   string
		values *chartValues
		nodes  []node
		want   map[string]any
		lines  int
		// wantLine is a part of the lines.
		wantLine string
	}{
		{name: "no pool nodes", values: &chartValues{}, nodes: []node{poolNode(map[string]string{"kubernetes.io/os": "linux"})}},
		{name: "labelled and tainted pools of the guide", values: &chartValues{},
			nodes: []node{poolNode(nil), poolNode(map[string]string{"nullify.io/pool": "jobs"}, jobsTaint), poolNode(map[string]string{"nullify.io/pool": "sandboxes"}, sandboxTaint)},
			want:  map[string]any{"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": jobsValues["nodeSelector"], "tolerations": jobsValues["tolerations"], "sandbox": sandboxValues}}},
			lines: 6, wantLine: "Node pool jobs: setup sets advanced.jobs.nodeSelector nullify.io/pool=jobs, because 1 node has the label: the task Jobs run only there."},
		{name: "a label without a taint", values: &chartValues{}, nodes: []node{poolNode(map[string]string{"nullify.io/pool": "jobs"})},
			want: map[string]any{"advanced": map[string]any{"jobs": map[string]any{"nodeSelector": jobsValues["nodeSelector"]}}}, lines: 2,
			wantLine: "Node pool jobs: to place the task Jobs another way, set advanced.jobs.nodeSelector or advanced.jobs.tolerations in a values file."},
		{name: "a taint without a label", values: &chartValues{}, nodes: []node{poolNode(nil, jobsTaint)},
			want: map[string]any{"advanced": map[string]any{"jobs": map[string]any{"tolerations": jobsValues["tolerations"]}}}, lines: 3,
			wantLine: "no node has the label nullify.io/pool=jobs, so the task Jobs may still run on other nodes. To keep them on the pool, label its nodes (kubectl label nodes <node> nullify.io/pool=jobs)"},
		{name: "values that place the Jobs keep them", values: withJobsSelector,
			nodes: []node{poolNode(map[string]string{"nullify.io/pool": "jobs"}, jobsTaint), poolNode(map[string]string{"nullify.io/pool": "sandboxes"}, sandboxTaint)},
			want:  map[string]any{"advanced": map[string]any{"jobs": map[string]any{"sandbox": sandboxValues}}}, lines: 3,
			wantLine: "Node pool sandboxes: setup sets advanced.jobs.sandbox.tolerations for the taint nullify.io/sandboxes (NoSchedule), because nodes have it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, lines := nodePoolValues(tt.values, nodeList{Items: tt.nodes})

			require.Equal(t, tt.want, got)
			require.Len(t, lines, tt.lines)
			require.Contains(t, strings.Join(lines, "\n"), tt.wantLine)
		})
	}
}

func TestNodePoolValuesLetTheJobsUseThePoolNodes(t *testing.T) {
	pool := poolNode(map[string]string{"nullify.io/pool": "jobs"}, taint{Key: "nullify.io/jobs", Effect: "NoSchedule"})
	values := &chartValues{}

	got, _ := nodePoolValues(values, nodeList{Items: []node{pool}})
	planned, err := decodeValues(got)
	require.NoError(t, err)
	job := podSpec{NodeSelector: planned.Advanced.Jobs.NodeSelector, Tolerations: planned.Advanced.Jobs.Tolerations}

	require.False(t, podSpec{}.accepts(pool), "without the values a Job does not tolerate the taint of the pool")
	require.True(t, job.accepts(pool))
}

func TestNodePoolsResultReportsTheCause(t *testing.T) {
	result := nodePoolsResult(errors.New(`nodes is forbidden: User "operator" cannot list resource "nodes"`))

	require.Equal(t, statusWarn, result.status)
	require.Contains(t, result.detail, `cannot list resource "nodes"`)
	require.Contains(t, result.fix, "kubectl auth can-i list nodes")
}
