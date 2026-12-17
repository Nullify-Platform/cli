package operator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// jobLimitManifest is a release whose one workload requests 2 CPUs.
const jobLimitManifest = `kind: Deployment
metadata: {name: nullify-api}
spec: {replicas: 1, template: {spec: {containers: [{resources: {requests: {cpu: "2", memory: 2Gi}}}]}}}
`

// readyNode is a node with the label pool, and the taint of the Jobs when
// pool is jobs.
func readyNode(name, pool, cpu string) string {
	taints := ""
	if pool == "jobs" {
		taints = `,"taints":[{"key":"jobs","effect":"NoSchedule"}]`
	}
	return fmt.Sprintf(`{"metadata":{"name":%q,"labels":{"pool":%q}},"spec":{"unschedulable":false%s},`+
		`"status":{"allocatable":{"cpu":%q,"memory":"256Gi"},"conditions":[{"type":"Ready","status":"True"}]}}`, name, pool, taints, cpu)
}

const daemonPod = `{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"j","containers":[{"resources":{"requests":{"cpu":"500m"}}}]},"status":{"phase":"Running"}}`

func TestSetupLimitsTheJobsToTheRoomOfTheirNodes(t *testing.T) {
	const jobsPool = `"nodeSelector":{"pool":"jobs"},"tolerations":[{"key":"jobs","operator":"Exists"}]`
	tests := []struct {
		name  string
		nodes []string
		pods  string
		jobs  string
		files string
		want  int
	}{
		{name: "only the nodes of the Jobs count", nodes: []string{readyNode("p", "platform", "32"), readyNode("j", "jobs", "3920m")}, jobs: jobsPool, want: 1},
		{name: "each pool gets a third of the room", nodes: []string{readyNode("p", "platform", "32"), readyNode("j", "jobs", "12")}, jobs: jobsPool, want: 4},
		{name: "the other Pods of the node count", nodes: []string{readyNode("p", "platform", "32"), readyNode("j", "jobs", "12")}, pods: daemonPod, jobs: jobsPool, want: 3},
		{name: "a larger request of a task class", nodes: []string{readyNode("p", "platform", "32"), readyNode("j", "jobs", "18")}, jobs: jobsPool + `,"taskClasses":{"pentest":{"resources":{"requests":{"cpu":"3"}}}}`, want: 2},
		{name: "a shared node keeps room for the release and one sandbox", nodes: []string{readyNode("a", "", "12")}, want: 2},
		{name: "a full cluster still runs one Job", nodes: []string{readyNode("a", "", "2")}, want: 1},
		{name: "the limit of a task class stays valid", nodes: []string{readyNode("a", "", "2")}, jobs: `"taskClasses":{"scan":{"maxConcurrent":2}}`, want: 2},
		{name: "a large cluster keeps the limit of the chart", nodes: []string{readyNode("a", "", "40")}},
		{name: "no node accepts a Job now", nodes: []string{readyNode("p", "platform", "32")}, jobs: jobsPool},
		{name: "the values files set the limit", nodes: []string{readyNode("a", "", "2")}, files: "advanced: {jobs: {maxConcurrent: 5}}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl *get nodes *", out: `{"items":[` + strings.Join(tt.nodes, ",") + `]}`},
				{match: "kubectl *get pods *", out: `{"items":[` + tt.pods + `]}`},
				{match: "kubectl *get deployments *", out: `{"items":[]}`},
				{match: "kubectl *get crd *"},
				{match: "kubectl *get configmap *"},
			})
			jobs := `{"maxConcurrent":10,"resources":{"requests":{"cpu":"1","memory":"2Gi"}}`
			if tt.jobs != "" {
				jobs += "," + tt.jobs
			}
			var raw map[string]any
			require.NoError(t, json.Unmarshal([]byte(`{"advanced":{"jobs":`+jobs+`}}}`), &raw))
			values, err := decodeValues(raw)
			require.NoError(t, err)
			values.manifest = jobLimitManifest
			s := &settings{}
			if tt.files != "" {
				path := filepath.Join(t.TempDir(), "own.yaml")
				require.NoError(t, os.WriteFile(path, []byte(tt.files), 0o600))
				s.values = []string{path}
			}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			k := testKube()
			k.stderr = new(bytes.Buffer)
			r := &setupRun{cmd: cmd, s: s, a: &answers{}, k: k, values: values}
			t.Cleanup(func() {
				for _, remove := range r.cleanup {
					remove()
				}
			})

			path, err := r.limitJobs(t.Context())

			require.NoError(t, err)
			if tt.want == 0 {
				require.Empty(t, path)
				require.Empty(t, r.jobLimitReason)
				return
			}
			written, err := readValuesFiles([]string{path})
			require.NoError(t, err)
			got, _ := valuesAt(written, maxConcurrentPath)
			require.EqualValues(t, tt.want, got)
			require.Contains(t, r.jobLimitReason, "raise it in a values file")
		})
	}
}

func TestSetupDoesNotLimitTheJobsWhenNodesAreAdded(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl *get nodes *", out: `{"items":[` + readyNode("a", "", "2") + `]}`},
		{match: "kubectl *get pods *", out: `{"items":[]}`},
	})
	k := testKube()
	k.nodeAutoscaler = true
	values := &chartValues{manifest: jobLimitManifest}
	values.Advanced.Jobs.MaxConcurrent = 10
	r := &setupRun{s: &settings{}, a: &answers{}, k: k, values: values}

	path, err := r.limitJobs(t.Context())

	require.NoError(t, err)
	require.Empty(t, path)
}

func TestASandboxTakesANodeOfItsOwnFirst(t *testing.T) {
	job, sandbox := podSpec{NodeSelector: map[string]string{"pool": "jobs"}}, podSpec{}
	var jobs, other schedulableNode
	jobs.node.Metadata.Labels = map[string]string{"pool": "jobs"}
	free := []resources{{milliCPU: 8000, memory: 64 << 30}, {milliCPU: 8000, memory: 64 << 30}}

	require.Equal(t, 1, sandboxNode([]schedulableNode{jobs, other}, free, job, sandbox))
	require.Equal(t, 0, sandboxNode([]schedulableNode{jobs}, free[:1], job, sandbox))
}

func TestDoctorComparesAllJobPoolsWithTheRoom(t *testing.T) {
	tests := []struct {
		name       string
		limit      int
		cpu        string
		selector   map[string]string
		autoscaler bool
		status     string
		text       string
	}{
		{name: "one pool fits and three do not", limit: 4, cpu: "12", status: statusWarn, text: "set advanced.jobs.maxConcurrent: 2"},
		{name: "all pools fit", limit: 2, cpu: "12", status: statusPass, text: "allows 6 Jobs"},
		{name: "no node accepts a Job", limit: 2, cpu: "12", selector: map[string]string{"pool": "jobs"}, status: statusWarn, text: "advanced.jobs.nodeSelector"},
		{name: "a node autoscaler", limit: 4, cpu: "12", autoscaler: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "helm *get manifest *", out: jobLimitManifest},
				{match: "kubectl *get nodes *", out: `{"items":[` + readyNode("a", "", tt.cpu) + `]}`},
				{match: "kubectl *get pods *", out: `{"items":[]}`},
				{match: "kubectl *get deployments *", out: `{"items":[]}`},
				{match: "kubectl *get crd *"},
				{match: "kubectl *get configmap *"},
			})
			k := testKube()
			k.nodeAutoscaler = tt.autoscaler
			values := &chartValues{}
			values.Advanced.Jobs.MaxConcurrent = tt.limit
			values.Advanced.Jobs.NodeSelector = tt.selector
			values.Advanced.Jobs.Resources.Requests = map[string]string{"cpu": "1"}
			r := &report{table: true}

			checkJobRoom(t.Context(), k, values, r)

			if tt.status == "" {
				require.Empty(t, r.results)
				return
			}
			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail+" "+r.results[0].fix, tt.text)
		})
	}
}
