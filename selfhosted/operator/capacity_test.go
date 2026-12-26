package operator

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

const demandManifest = `
kind: Deployment
metadata: {name: nullify-api}
spec:
  replicas: 2
  template:
    spec:
      initContainers:
        - {name: wait, resources: {requests: {cpu: 100m, memory: 64Mi}}}
      containers:
        - {name: api, resources: {requests: {cpu: 500m, memory: 1Gi}}}
        - {name: sidecar, resources: {requests: {cpu: 250m, memory: 256Mi}}}
---
kind: StatefulSet
metadata: {name: nullify-postgresql}
spec:
  template:
    spec:
      containers:
        - {name: postgresql, resources: {requests: {cpu: "1", memory: 2Gi}}}
---
kind: Job
metadata: {name: nullify-vulndb-refresh-1a2b3c}
spec:
  template:
    spec:
      containers:
        - {name: refresh, resources: {requests: {cpu: 1250m, memory: 1Gi}}}
---
kind: Job
metadata:
  name: nullify-migrate
  annotations: {helm.sh/hook: "pre-install,pre-upgrade"}
spec:
  template:
    spec:
      containers:
        - {name: migrate, resources: {requests: {cpu: "4"}}}
---
kind: CronJob
metadata: {name: nullify-retention}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - {name: r, resources: {requests: {cpu: "8"}}}
`

func TestManifestDemand(t *testing.T) {
	got, err := manifestDemand(demandManifest)

	require.NoError(t, err)
	require.Equal(t, resources{milliCPU: 2*750 + 1000 + 1250, memory: 2*(1<<30+256<<20) + 2<<30 + 1<<30}, got.total, "the release Job counts; the hook Job and the CronJob do not")
	require.Len(t, got.workloads, 3)
	require.Equal(t, "nullify-api", got.workloads[0].name)
	require.Equal(t, resources{milliCPU: 750, memory: 1<<30 + 256<<20}, got.workloads[0].perPod)
	require.Equal(t, int64(2), got.workloads[0].pods)
	require.Equal(t, "nullify-postgresql", got.workloads[1].name)
	require.Equal(t, resources{milliCPU: 1000, memory: 2 << 30}, got.workloads[1].perPod)
	require.Equal(t, "nullify-vulndb-refresh-1a2b3c", got.workloads[2].name)
	require.Equal(t, int64(1), got.workloads[2].pods)
	require.Len(t, got.cronJobs, 1)
	require.Equal(t, "nullify-retention", got.cronJobs[0].name)
	require.Equal(t, resources{milliCPU: 8000}, got.cronJobs[0].perPod)
}

func TestCronJobRoomResultComparesWithEachNode(t *testing.T) {
	three := nodeCapacity{nodes: 3, schedulable: []schedulableNode{{}, {}, {}}}
	plan := placement{free: []resources{{2200, 8 << 30}, {1900, 8 << 30}, {1000, 8 << 30}}}
	small := workload{name: "nullify-retention", perPod: resources{100, 1 << 30}}
	first := workload{name: "nullify-vulndb-first-import", perPod: resources{2750, 1 << 30}}

	_, blocked := cronJobRoomResult([]workload{small}, three, plan)
	require.False(t, blocked)

	got, blocked := cronJobRoomResult([]workload{small, first}, three, plan)
	require.True(t, blocked, "5.1 CPU are free on three nodes, but no node has 2.75")
	require.Equal(t, statusWarn, got.status)
	require.Equal(t, "no node has room for a Pod of CronJob nullify-vulndb-first-import next to the release: it requests 2.8 CPU, 1.0 GiB memory, "+
		"and the node with the most free CPU that accepts it has 2.2 CPU, 8.0 GiB memory", got.detail)
}

func TestCapacityResult(t *testing.T) {
	demand := workloadDemand{total: resources{milliCPU: 4000, memory: 8 << 30}}
	refresh := &workload{name: "nullify-vulndb-refresh", perPod: resources{milliCPU: 1250, memory: 1 << 30}}
	template := &schedulableNode{allocatable: resources{3920, 15 << 30}}
	template.node.Metadata.Name = "ip-10-0-1-5"
	short := placement{pending: []pendingPod{{workload: refresh}}, addNodes: 1, template: template}
	tests := []struct {
		name       string
		capacity   nodeCapacity
		plan       placement
		autoscaler string
		wantStatus string
		wantDetail string
		wantFix    string
	}{
		{name: "room to spare", capacity: nodeCapacity{nodes: 3, allocatable: resources{12000, 48 << 30}}, wantStatus: statusPass,
			wantDetail: "the release requests 4.0 CPU, 8.0 GiB memory of 12.0 CPU, 48.0 GiB memory free on 3 nodes (task Jobs not counted)"},
		{name: "a Pod with no room fails and names the nodes to add", capacity: nodeCapacity{nodes: 2, allocatable: resources{7840, 30 << 30}}, plan: short, wantStatus: statusFail,
			wantDetail: "no current node has room for nullify-vulndb-refresh (1.2 CPU, 1.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end",
			wantFix:    "add 1 node like ip-10-0-1-5 (3.9 CPU, 15.0 GiB memory allocatable) (sizing.md). If a node autoscaler adds nodes for Pending Pods, pass --node-autoscaler."},
		{name: "with a node autoscaler a Pod with no room warns", capacity: nodeCapacity{nodes: 2, allocatable: resources{7840, 30 << 30}}, plan: short, autoscaler: "cluster-autoscaler", wantStatus: statusWarn,
			wantDetail: "no current node has room for nullify-vulndb-refresh (1.2 CPU, 1.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end; cluster-autoscaler must add them",
			wantFix:    "add 1 node like ip-10-0-1-5 (3.9 CPU, 15.0 GiB memory allocatable) (sizing.md)."},
		{name: "a Pod larger than each node names a larger node", capacity: nodeCapacity{nodes: 2, allocatable: resources{7840, 30 << 30}},
			plan: placement{pending: []pendingPod{{workload: refresh}}, tooLarge: []string{"nullify-vulndb-refresh"}}, wantStatus: statusFail,
			wantDetail: "no current node has room for nullify-vulndb-refresh (1.2 CPU, 1.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end",
			wantFix:    "add a larger node that accepts nullify-vulndb-refresh, or lower advanced.<component>.resources.requests (sizing.md). If a node autoscaler adds nodes for Pending Pods, pass --node-autoscaler."},
		{name: "no node fails", capacity: nodeCapacity{}, wantStatus: statusFail,
			wantDetail: "no Ready node accepts the Pods of the release now (every node is cordoned, not Ready, tainted or excluded by nodeSelector)"},
		{name: "no node on Fargate warns", capacity: nodeCapacity{}, autoscaler: "EKS Fargate", wantStatus: statusWarn,
			wantDetail: "no Ready node accepts the Pods of the release now (every node is cordoned, not Ready, tainted or excluded by nodeSelector); EKS Fargate must add nodes for them"},
		{name: "a fit with no room for Jobs", capacity: nodeCapacity{nodes: 1, allocatable: resources{4400, 16 << 30}}, wantStatus: statusWarn,
			wantDetail: "the release requests 4.0 CPU, 8.0 GiB memory of 4.4 CPU, 16.0 GiB memory free on 1 nodes, with no room left for task Jobs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := capacityResult(demand, tt.capacity, resources{}, tt.plan, tt.autoscaler)

			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
			if tt.wantFix != "" {
				require.Equal(t, tt.wantFix, got.fix)
			}
		})
	}
}

func TestPlaceRelease(t *testing.T) {
	const ready = `"conditions":[{"type":"Ready","status":"True"}]`
	nodes := decodeJSON[nodeList](t, `{"items":[
		{"metadata":{"name":"a"},"spec":{},"status":{"allocatable":{"cpu":"3920m","memory":"15Gi"},`+ready+`}},
		{"metadata":{"name":"b"},"spec":{},"status":{"allocatable":{"cpu":"3920m","memory":"15Gi"},`+ready+`}}]}`)
	api := workload{name: "api", perPod: resources{milliCPU: 1200, memory: 2 << 30}, pods: 4}
	refresh := workload{name: "vulndb-refresh", perPod: resources{milliCPU: 1250, memory: 1 << 30}, pods: 1}
	daemons := map[string]resources{"a": {milliCPU: 400, memory: 512 << 20}, "b": {milliCPU: 400, memory: 512 << 20}}

	t.Run("the totals fit, but with the first import Job one Pod has no room on any node", func(t *testing.T) {
		workloads := []workload{api, refresh}
		capacity, err := schedulableCapacity(nodes, workloads)
		require.NoError(t, err)

		plan := placeRelease(workloads, capacity, daemons, daemons)

		require.Len(t, plan.pending, 1)
		require.Equal(t, 1, plan.addNodes)
		require.Equal(t, "a", plan.template.node.Metadata.Name)
		require.Empty(t, plan.tooLarge)
	})
	t.Run("everything fits", func(t *testing.T) {
		smaller := api
		smaller.pods = 2
		workloads := []workload{smaller, refresh}
		capacity, err := schedulableCapacity(nodes, workloads)
		require.NoError(t, err)

		plan := placeRelease(workloads, capacity, daemons, daemons)

		require.Empty(t, plan.pending)
		require.Zero(t, plan.addNodes)
	})
	t.Run("several Pods count the nodes to add", func(t *testing.T) {
		workloads := []workload{{name: "big", perPod: resources{milliCPU: 3000, memory: 1 << 30}, pods: 4}}
		capacity, err := schedulableCapacity(nodes, workloads)
		require.NoError(t, err)

		plan := placeRelease(workloads, capacity, nil, daemons)

		require.Len(t, plan.pending, 2)
		require.Equal(t, 2, plan.addNodes)
	})
	t.Run("a Pod larger than a node and a Pod no node accepts", func(t *testing.T) {
		workloads := []workload{
			{name: "huge", perPod: resources{milliCPU: 8000}, pods: 1},
			{name: "gpu", pod: podSpec{NodeSelector: map[string]string{"gpu": "true"}}, pods: 1},
			{name: "small", perPod: resources{milliCPU: 100}, pods: 1},
		}
		capacity, err := schedulableCapacity(nodes, workloads)
		require.NoError(t, err)

		plan := placeRelease(workloads, capacity, nil, nil)

		require.ElementsMatch(t, []string{"huge", "gpu"}, plan.tooLarge)
		require.Zero(t, plan.addNodes)
	})
}

func TestSchedulableCapacity(t *testing.T) {
	const ready = `"conditions":[{"type":"Ready","status":"True"}]`
	const nodes = `{"items":[
		{"metadata":{"name":"plain"},"spec":{},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},` + ready + `}},
		{"metadata":{"name":"cordoned"},"spec":{"unschedulable":true},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},` + ready + `}},
		{"metadata":{"name":"tainted"},"spec":{"taints":[{"effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},` + ready + `}},
		{"metadata":{"name":"not-ready"},"spec":{},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},"conditions":[{"type":"Ready","status":"False"}]}},
		{"metadata":{"name":"prefer"},"spec":{"taints":[{"effect":"PreferNoSchedule"}]},"status":{"allocatable":{"cpu":"3500m","memory":"8Gi"},` + ready + `}},
		{"metadata":{"name":"db","labels":{"pool":"db"}},"spec":{"taints":[{"key":"pool","value":"db","effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"8","memory":"64Gi"},` + ready + `}},
		{"metadata":{"name":"wide"},"spec":{},"status":{"allocatable":{"cpu":"16","memory":"2Gi"},` + ready + `}}]}`
	dbPool := podSpec{NodeSelector: map[string]string{"pool": "db"}, Tolerations: []toleration{{Key: "pool", Operator: "Equal", Value: "db", Effect: "NoSchedule"}}}
	api := workload{name: "api", perPod: resources{milliCPU: 1000, memory: 1 << 30}}
	database := workload{name: "postgresql", perPod: resources{milliCPU: 4000, memory: 32 << 30}, pod: dbPool}
	tests := []struct {
		name       string
		workloads  []workload
		wantNodes  int
		wantAlloc  resources
		wantUsable map[string]bool
	}{
		{name: "no workloads use the untainted Ready nodes", wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}},
		{name: "a dedicated pool counts for the workload that selects and tolerates it",
			workloads: []workload{api, database}, wantNodes: 4, wantAlloc: resources{milliCPU: 31500, memory: 90 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true, "db": true}},
		{name: "a Pod that fits no node still counts the nodes that accept it",
			workloads: []workload{{name: "big", perPod: resources{milliCPU: 8000, memory: 8 << 30}}}, wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}},
		{name: "a selector that matches no node adds no node",
			workloads: []workload{api, {name: "gpu", pod: podSpec{NodeSelector: map[string]string{"gpu": "true"}}}}, wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := schedulableCapacity(decodeJSON[nodeList](t, nodes), tt.workloads)

			require.NoError(t, err)
			require.Equal(t, tt.wantNodes, got.nodes)
			require.Equal(t, tt.wantAlloc, got.allocatable)
			require.Equal(t, tt.wantUsable, got.usable)
		})
	}
}

func TestOthersRequested(t *testing.T) {
	const pods = `{"items":[
		{"metadata":{"labels":{"app.kubernetes.io/instance":"nullify"}},"spec":{"containers":[{"resources":{"requests":{"cpu":"1"}}}]},"status":{"phase":"Running"}},
		{"metadata":{"labels":{"nullify.io/job-owner":"nullify"}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"4"}}}]},"status":{"phase":"Running"}},
		{"metadata":{"labels":{"nullify.io/job-owner":"nullify-2"}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"500m"}}}]},"status":{"phase":"Running"}},
		{"metadata":{"labels":{}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"250m","memory":"128Mi"}}}]},"status":{"phase":"Running"}},
		{"metadata":{"labels":{}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"2"}}}]},"status":{"phase":"Succeeded"}}]}`

	got, err := othersRequested(decodeJSON[requestedPods](t, pods), "nullify", nil)

	require.NoError(t, err)
	require.Equal(t, resources{milliCPU: 750, memory: 128 << 20}, got)
}

func TestNodePressureResult(t *testing.T) {
	const healthy = `{"items":[{"metadata":{"name":"n1"},"status":{"conditions":[{"type":"DiskPressure","status":"False"},{"type":"Ready","status":"True"}]}}]}`
	const pressured = `{"items":[{"metadata":{"name":"n1"},"status":{"conditions":[{"type":"DiskPressure","status":"True"},{"type":"Ready","status":"True"}]}},
		{"metadata":{"name":"n2"},"status":{"conditions":[{"type":"MemoryPressure","status":"True"}]}}]}`

	require.Equal(t, statusPass, nodePressureResult(decodeJSON[nodeList](t, healthy), nil).status)

	got := nodePressureResult(decodeJSON[nodeList](t, pressured), nil)
	require.Equal(t, statusFail, got.status)
	require.Equal(t, "n1 DiskPressure, n2 MemoryPressure: the kubelet evicts Pods and refuses new ones", got.detail)
}

func TestEffectiveRequests(t *testing.T) {
	tests := []struct {
		name string
		pod  string
		want resources
	}{
		{name: "limits stand in for missing requests",
			pod:  `{"containers":[{"resources":{"limits":{"cpu":"1","memory":"1Gi"}}},{"resources":{"requests":{"cpu":"100m"},"limits":{"cpu":"2","memory":"512Mi"}}}]}`,
			want: resources{milliCPU: 1100, memory: 1<<30 + 512<<20}},
		{name: "a native sidecar adds to the sum",
			pod:  `{"initContainers":[{"restartPolicy":"Always","resources":{"requests":{"cpu":"200m","memory":"64Mi"}}}],"containers":[{"resources":{"requests":{"cpu":"500m","memory":"1Gi"}}}]}`,
			want: resources{milliCPU: 700, memory: 1<<30 + 64<<20}},
		{name: "an init container is the peak on top of the sidecars before it",
			pod:  `{"initContainers":[{"restartPolicy":"Always","resources":{"requests":{"cpu":"200m"}}},{"resources":{"requests":{"cpu":"2"}}}],"containers":[{"resources":{"requests":{"cpu":"500m"}}}]}`,
			want: resources{milliCPU: 2200}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeJSON[podSpec](t, tt.pod).effectiveRequests()

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCheckCapacity(t *testing.T) {
	const manifest = `
kind: Deployment
metadata: {name: nullify-api}
spec:
  replicas: 1
  template:
    spec:
      tolerations: [{key: dedicated, operator: Equal, value: nullify, effect: NoSchedule}]
      containers:
        - {name: api, resources: {requests: {cpu: "3", memory: 4Gi}}}
`
	const ready = `"conditions":[{"type":"Ready","status":"True"}]`
	nodes := func(extra string) string {
		return `{"items":[
			{"metadata":{"name":"n1"},"spec":{},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},` + ready + `}},
			{"metadata":{"name":"n2"},"spec":{"taints":[{"key":"dedicated","value":"nullify","effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},` + ready + `}},
			{"metadata":{"name":"n3"},"spec":{"taints":[{"key":"gpu","effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"4","memory":"16Gi"},"conditions":[{"type":"Ready","status":"True"},{"type":"DiskPressure","status":"True"}]}}` + extra + `]}`
	}
	tests := []struct {
		name       string
		nodes      string
		pods       string
		autoscaler bool
		wantStatus map[string]string
		wantDetail string
	}{
		{name: "a node that the release tolerates is usable and a pressured node it cannot use only warns",
			nodes:      nodes(""),
			pods:       `{"items":[]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, nodeDiskCheck: statusNotChecked, "node capacity": statusPass},
			wantDetail: "the release requests 3.0 CPU, 4.0 GiB memory of 8.0 CPU, 32.0 GiB memory free on 2 nodes (task Jobs not counted)"},
		{name: "others count only on usable nodes, and not Pending or unscheduled Pods",
			nodes: nodes(""),
			pods: `{"items":[
				{"metadata":{},"spec":{"nodeName":"n3","containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Pending"}},
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Pending"}},
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"cpu":"1"}}}]},"status":{"phase":"Running"}}]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, nodeDiskCheck: statusNotChecked, "node capacity": statusPass},
			wantDetail: "the release requests 3.0 CPU, 4.0 GiB memory of 7.0 CPU, 32.0 GiB memory free on 2 nodes (task Jobs not counted)"},
		{name: "task Job Pods of the release do not count and a Pod with no room fails without a node autoscaler",
			nodes: nodes(""),
			pods: `{"items":[
				{"metadata":{"labels":{"nullify.io/job-owner":"nullify"}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"4"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"2"}}}]},"status":{"phase":"Running"}},
				{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"500m"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"1"}}}]},"status":{"phase":"Running"}}]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, nodeDiskCheck: statusNotChecked, "node capacity": statusFail},
			wantDetail: "no current node has room for nullify-api (3.0 CPU, 4.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end"},
		{name: "a Pod with the quantities that Kubernetes stores for a part of a byte or of a millicore counts",
			nodes: nodes(""),
			pods: `{"items":[
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"2000000u","memory":"107374182400m"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"1500000000n","memory":"1Gi"}}}]},"status":{"phase":"Running"}}]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, nodeDiskCheck: statusNotChecked, "node capacity": statusFail},
			wantDetail: "no current node has room for nullify-api (3.0 CPU, 4.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end"},
		{name: "a cluster-autoscaler turns the shortfall into a warning",
			nodes:      nodes(""),
			pods:       `{"items":[{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"2"}}}]},"status":{"phase":"Running"}},{"metadata":{},"spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"2"}}}]},"status":{"phase":"Running"}}]}`,
			autoscaler: true,
			wantStatus: map[string]string{"node pressure": statusWarn, nodeDiskCheck: statusNotChecked, "node capacity": statusWarn},
			wantDetail: "no current node has room for nullify-api (3.0 CPU, 4.0 GiB memory), after the other Pods; helm and the vulnerability matcher wait for them, so the install does not end; cluster-autoscaler must add them"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			responses := []response{{match: "kubectl get nodes *", out: tt.nodes}, {match: "kubectl get pods *", out: tt.pods}}
			if tt.autoscaler {
				responses = append(responses, response{match: "kubectl * get configmap cluster-autoscaler-status *", out: "configmap/cluster-autoscaler-status\n"})
			}
			fakeTools(t, responses)
			r := &report{table: true}
			values := &chartValues{manifest: manifest}
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			checkCapacity(t.Context(), k, values, r)

			got := map[string]string{}
			for _, result := range r.results {
				got[result.check] = result.status
				if result.check == "node capacity" {
					require.Equal(t, tt.wantDetail, result.detail)
				}
			}
			require.Equal(t, tt.wantStatus, got)
		})
	}
}

func TestParseQuantities(t *testing.T) {
	tests := []struct {
		name     string
		parse    func(string) (int64, error)
		quantity string
		want     int64
	}{
		{name: "millicores", parse: parseCPU, quantity: "200m", want: 200},
		{name: "cores", parse: parseCPU, quantity: "0.5", want: 500},
		{name: "microcores round up", parse: parseCPU, quantity: "1500u", want: 2},
		{name: "nanocores round up", parse: parseCPU, quantity: "250000001n", want: 251},
		{name: "bytes", parse: parseMemory, quantity: "1048576", want: 1 << 20},
		{name: "an exponent", parse: parseMemory, quantity: "1e3", want: 1000},
		{name: "millibytes", parse: parseMemory, quantity: "107374182400m", want: 107374183},
		{name: "tebibytes", parse: parseMemory, quantity: "2Ti", want: 2 << 40},
		{name: "pebibytes", parse: parseMemory, quantity: "2Pi", want: 2 << 50},
		{name: "exbibytes", parse: parseMemory, quantity: "2Ei", want: 2 << 60},
		{name: "petabytes", parse: parseMemory, quantity: "2P", want: 2e15},
		{name: "exabytes", parse: parseMemory, quantity: "2E", want: 2e18},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.parse(tt.quantity)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSandboxFitResult(t *testing.T) {
	const ready = `"conditions":[{"type":"Ready","status":"True"}]`
	const nodes = `{"items":[
		{"metadata":{"name":"small","labels":{"nullify.io/pool":"8x32"}},"spec":{},"status":{"allocatable":{"cpu":"7910m","memory":"30Gi"},` + ready + `}},
		{"metadata":{"name":"tiny","labels":{"nullify.io/pool":"tiny"}},"spec":{},"status":{"allocatable":{"cpu":"1500m","memory":"16Gi"},` + ready + `}},
		{"metadata":{"name":"8x16","labels":{"nullify.io/pool":"8x16"}},"spec":{},"status":{"allocatable":{"cpu":"7900m","memory":"14848Mi"},` + ready + `}},
		{"metadata":{"name":"4x16","labels":{"nullify.io/pool":"4x16"}},"spec":{},"status":{"allocatable":{"cpu":"3920m","memory":"14848Mi","ephemeral-storage":"65Gi"},` + ready + `}},
		{"metadata":{"name":"tight","labels":{"nullify.io/pool":"tight"}},"spec":{},"status":{"allocatable":{"cpu":"2800m","memory":"30Gi","ephemeral-storage":"200Gi"},` + ready + `}},
		{"metadata":{"name":"disk50","labels":{"nullify.io/pool":"disk50"}},"spec":{},"status":{"allocatable":{"cpu":"16","memory":"64Gi","ephemeral-storage":"50Gi"},` + ready + `}},
		{"metadata":{"name":"large","labels":{"nullify.io/pool":"sandboxes"}},"spec":{"taints":[{"key":"nullify.io/pool","value":"sandboxes","effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"15890m","memory":"60Gi"},` + ready + `}},
		{"metadata":{"name":"cordoned","labels":{"nullify.io/pool":"sandboxes"}},"spec":{"unschedulable":true,"taints":[{"key":"nullify.io/pool","value":"sandboxes","effect":"NoSchedule"}]},"status":{"allocatable":{"cpu":"64","memory":"256Gi"},` + ready + `}}]}`
	const medium = "the medium sandbox (4.0 CPU, 16.0 GiB memory, 100 GiB ephemeral storage) for most repositories"
	const large = "the large sandbox (8.0 CPU, 32.0 GiB memory, 120 GiB ephemeral storage) for Maven, Gradle and sbt builds, repositories with more than 50 projects, and inputs of more than 1.5 GiB"
	const xlarge = "the xlarge sandbox (8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage) for repositories with more than 200 projects or more than 3 GiB of input"
	sandboxPool := podSpec{NodeSelector: map[string]string{"nullify.io/pool": "sandboxes"},
		Tolerations: []toleration{{Key: "nullify.io/pool", Operator: "Equal", Value: "sandboxes", Effect: "NoSchedule"}}}
	pool := func(name string) podSpec { return podSpec{NodeSelector: map[string]string{"nullify.io/pool": name}} }
	chartHeadroom := sandboxSize(1000, 1, 5)
	tests := []struct {
		name       string
		pods       string
		sandbox    podSpec
		headroom   sandboxRoom
		overhead   sandboxRoom
		newNode    *sandboxRoom
		wantStatus string
		wantDetail string
	}{
		{name: "8 vCPU nodes take the medium sandbox and only warn for the larger ones", pods: `{"items":[]}`, sandbox: pool("8x32"), wantStatus: statusWarn,
			wantDetail: "no sandbox node can take " + large + ", nor " + xlarge + "; their scans run capped to the largest sandbox node, slower, and can run out of memory or disk " +
				"(small has 7.9 CPU, 30.0 GiB memory free)"},
		{name: "nodes too small for the smallest sandbox fail", pods: `{"items":[]}`, sandbox: pool("tiny"), wantStatus: statusFail,
			wantDetail: "no sandbox node can take the smallest sandbox (2.0 CPU, 8.0 GiB memory, 60 GiB ephemeral storage), so the release refuses every sandbox and the scans that need one do not run " +
				"(tiny has 1.5 CPU, 16.0 GiB memory free)"},
		{name: "a node of 4 vCPU and 16 GiB takes the smallest sandbox", pods: `{"items":[]}`, sandbox: pool("4x16"), headroom: chartHeadroom, wantStatus: statusWarn,
			wantDetail: "no sandbox node can take " + medium + ", nor " + large + ", nor " + xlarge + "; their scans run capped to the largest sandbox node, slower, and can run out of memory or disk " +
				"(4x16 has 2.9 CPU, 13.5 GiB memory, 60 GiB ephemeral storage free)"},
		{name: "the overhead of the RuntimeClass takes the rest of the node", pods: `{"items":[]}`, sandbox: pool("4x16"), headroom: chartHeadroom, overhead: sandboxRoom{resources: resources{milliCPU: 1000}}, wantStatus: statusFail,
			wantDetail: "no sandbox node can take the smallest sandbox (2.0 CPU, 8.0 GiB memory, 60 GiB ephemeral storage), so the release refuses every sandbox and the scans that need one do not run " +
				"(4x16 has 1.9 CPU, 13.5 GiB memory, 60 GiB ephemeral storage free)"},
		{name: "a pool without nodes has the size of the values", pods: `{"items":[]}`, sandbox: pool("gpu"), headroom: chartHeadroom, newNode: new(sandboxSize(16000, 64, 200)), wantStatus: statusPass,
			wantDetail: "a sandbox node takes every sandbox size, up to 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage (a new node of advanced.jobs.sandbox.nodeSize has 15.0 CPU, 63.0 GiB memory, 195 GiB ephemeral storage free)"},
		{name: "new nodes that are too small", pods: `{"items":[]}`, sandbox: pool("gpu"), headroom: chartHeadroom, newNode: new(sandboxSize(2000, 16, 200)), wantStatus: statusFail,
			wantDetail: "no sandbox node can take the smallest sandbox (2.0 CPU, 8.0 GiB memory, 60 GiB ephemeral storage), so the release refuses every sandbox and the scans that need one do not run " +
				"(a new node of advanced.jobs.sandbox.nodeSize has 1.0 CPU, 15.0 GiB memory, 195 GiB ephemeral storage free)"},
		{name: "a sandbox pool node that the selector and tolerations accept takes every size", pods: `{"items":[]}`, sandbox: sandboxPool, wantStatus: statusPass,
			wantDetail: "a sandbox node takes every sandbox size, up to 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage (large has 15.9 CPU, 60.0 GiB memory free)"},
		{name: "a running sandbox Job, a finished Pod and an unscheduled Pod hold nothing",
			pods: `{"items":[
				{"metadata":{"ownerReferences":[{"kind":"Job"}]},"spec":{"nodeName":"large","containers":[{"resources":{"requests":{"cpu":"8","memory":"36Gi"}}}]},"status":{"phase":"Running"}},
				{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"large","containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Succeeded"}},
				{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Pending"}}]}`,
			sandbox: sandboxPool, wantStatus: statusPass,
			wantDetail: "a sandbox node takes every sandbox size, up to 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage (large has 15.9 CPU, 60.0 GiB memory free)"},
		{name: "DaemonSet and static Pods stay on the node and count",
			pods: `{"items":[
				{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"large","containers":[{"resources":{"requests":{"cpu":"4","memory":"8Gi"}}}]},"status":{"phase":"Running"}},
				{"metadata":{"annotations":{"kubernetes.io/config.mirror":"x"}},"spec":{"nodeName":"large","containers":[{"resources":{"requests":{"cpu":"4"}}}]},"status":{"phase":"Running"}}]}`,
			sandbox: sandboxPool, wantStatus: statusWarn,
			wantDetail: "no sandbox node can take " + large + ", nor " + xlarge + "; their scans run capped to the largest sandbox node, slower, and can run out of memory or disk " +
				"(large has 7.9 CPU, 52.0 GiB memory free)"},
		{name: "a node of 8 vCPU and 16 GiB takes a capped medium sandbox", pods: `{"items":[]}`, sandbox: pool("8x16"), headroom: chartHeadroom, wantStatus: statusWarn,
			wantDetail: "no sandbox node can take " + medium + ", nor " + large + ", nor " + xlarge + "; their scans run capped to the largest sandbox node, slower, and can run out of memory or disk " +
				"(8x16 has 6.9 CPU, 13.5 GiB memory free)"},
		{name: "the headroom of the launcher counts when the DaemonSets ask for less",
			pods:    `{"items":[{"metadata":{"ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"tight","containers":[{"resources":{"requests":{"cpu":"300m"}}}]},"status":{"phase":"Running"}}]}`,
			sandbox: pool("tight"), headroom: chartHeadroom, wantStatus: statusFail,
			wantDetail: "no sandbox node can take the smallest sandbox (2.0 CPU, 8.0 GiB memory, 60 GiB ephemeral storage), so the release refuses every sandbox and the scans that need one do not run " +
				"(tight has 1.8 CPU, 29.0 GiB memory, 195 GiB ephemeral storage free)"},
		{name: "a node with a small disk fails", pods: `{"items":[]}`, sandbox: pool("disk50"), headroom: chartHeadroom, wantStatus: statusFail,
			wantDetail: "no sandbox node can take the smallest sandbox (2.0 CPU, 8.0 GiB memory, 60 GiB ephemeral storage), so the release refuses every sandbox and the scans that need one do not run " +
				"(disk50 has 15.0 CPU, 63.0 GiB memory, 45 GiB ephemeral storage free)"},
		{name: "no Ready node accepts the sandbox Pods only warns", pods: `{"items":[]}`,
			sandbox: pool("gpu"), wantStatus: statusWarn,
			wantDetail: "no Ready node accepts the sandbox Pods now (advanced.jobs.sandbox.nodeSelector and tolerations)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			needs := sandboxNeeds{pod: tt.sandbox, headroom: tt.headroom, overhead: tt.overhead, newNode: tt.newNode, smallest: sandboxSize(2000, 8, 60)}

			got, err := sandboxFitResult(decodeJSON[nodeList](t, nodes), decodeJSON[requestedPods](t, tt.pods), needs)

			require.ErrorIs(t, err, nil)
			require.Equal(t, sandboxCapacityCheck, got.check)
			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
		})
	}
}

func TestNodeDiskResult(t *testing.T) {
	const nodes = `{"items":[
		{"metadata":{"name":"platform","labels":{"pool":"platform"}},"spec":{},"status":{"allocatable":{%s},"conditions":[{"type":"Ready","status":"True"}]}},
		{"metadata":{"name":"jobs","labels":{"pool":"jobs"}},"spec":{},"status":{"allocatable":{%s},"conditions":[{"type":"Ready","status":"True"}]}}]}`
	platform := []workload{{pod: podSpec{NodeSelector: map[string]string{"pool": "platform"}}}}
	disk := func(size string) string { return `"cpu":"4","ephemeral-storage":"` + size + `"` }
	tests := []struct {
		name           string
		platform, jobs string
		want           checkResult
	}{
		{name: "room on each node", platform: disk("60Gi"), jobs: disk("40Gi"), want: checkResult{check: nodeDiskCheck, status: statusPass, detail: "each node has room for the images and one scratch volume"}},
		{name: "small disks", platform: disk("45Gi"), jobs: disk("28Gi"), want: checkResult{check: nodeDiskCheck, status: statusWarn,
			detail: "the images and one scratch volume need more disk than these nodes have, and a full disk makes the kubelet evict Pods: platform has 45 GiB of 50 GiB, jobs has 28 GiB of 40 GiB",
			fix:    "use nodes with at least 50 GiB of allocatable ephemeral storage (sizing.md)"}},
		{name: "a node that reports no disk is left out", platform: disk("60Gi"), jobs: `"cpu":"4"`, want: checkResult{check: nodeDiskCheck, status: statusPass, detail: "each node has room for the images and one scratch volume"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, `{"advanced":{"jobs":{"scratchSize":"20Gi","nodeSelector":{"pool":"jobs"}},"vulnDatabase":{"enabled":true,"refresh":{"scratch":"30Gi"}}}}`))
			require.NoError(t, err)

			got, err := nodeDiskResult(values, decodeJSON[nodeList](t, fmt.Sprintf(nodes, tt.platform, tt.jobs)), platform)

			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestReadSandboxNeedsAddsTheSchedulingOfTheRuntimeClass(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get runtimeclass gvisor *", out: `{"overhead":{"podFixed":{"cpu":"250m","memory":"64Mi"}},
		"scheduling":{"nodeSelector":{"sandbox":"gvisor","pool":"class"},"tolerations":[{"key":"sandbox","operator":"Exists"}]}}`}})
	values, err := decodeValues(mustMap(t, `{"advanced":{"jobs":{"sandbox":{"runtimeClassName":"gvisor","minimumCPU":"2","nodeSelector":{"pool":"values"},"tolerations":[{"key":"own","operator":"Exists"}],"nodeSize":{"cpu":"16","memory":"64Gi"}}}}}`))
	require.NoError(t, err)

	needs, err := readSandboxNeeds(t.Context(), testKube(), values)

	require.NoError(t, err)
	require.Equal(t, sandboxNeeds{
		pod: podSpec{NodeSelector: map[string]string{"sandbox": "gvisor", "pool": "values"},
			Tolerations: []toleration{{Key: "own", Operator: "Exists"}, {Key: "sandbox", Operator: "Exists"}}},
		overhead: sandboxRoom{resources: resources{milliCPU: 250, memory: 64 << 20}},
		smallest: sandboxSize(2000, 8, 60),
		newNode:  &sandboxRoom{resources: resources{milliCPU: 16000, memory: 64 << 30}},
	}, needs)
}

func TestAReleaseWithoutSandboxesNeedsNoRuntimeClass(t *testing.T) {
	needed, notNeeded := true, false
	for _, tt := range []struct {
		name   string
		needed *bool
		want   map[string]string
	}{
		{name: "a product runs sandboxes", needed: &needed, want: map[string]string{"advanced.jobs.sandbox.runtimeClassName": statusFail, sandboxCapacityCheck: statusFail}},
		{name: "no product runs sandboxes", needed: &notNeeded, want: map[string]string{"advanced.jobs.sandbox.runtimeClassName": statusSkip, sandboxCapacityCheck: statusSkip, sandboxIsolationCheck: statusSkip, sandboxPortCheck: statusSkip}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get nodes *", out: `{"items":[{"metadata":{"name":"small"},"status":{"allocatable":{"cpu":"1","memory":"4Gi"},"conditions":[{"type":"Ready","status":"True"}]}}]}`},
				{match: "kubectl*get pods *", out: `{"items":[]}`},
				{match: "kubectl*get runtimeclass *"},
			})
			values, err := decodeValues(mustMap(t, `{"advanced":{"jobs":{"sandbox":{"runtimeClassName":"gvisor"}}}}`))
			require.NoError(t, err)
			values.facts.SandboxesNeeded = tt.needed
			r := &report{table: true}

			checkRuntimeClasses(t.Context(), testKube(), values, r)
			checkSandboxCapacity(t.Context(), testKube(), values, r)
			probeSandboxIsolation(t.Context(), testKube(), values, r)

			for check, status := range tt.want {
				require.True(t, slices.ContainsFunc(r.results, func(result checkResult) bool { return result.check == check && result.status == status }), "%s %s in %v", check, status, r.results)
			}
		})
	}
}

func TestPreflightRunsTheSandboxCapacityRow(t *testing.T) {
	const nodes = `{"items":[{"metadata":{"name":"sandbox","labels":{"nullify.io/pool":"sandboxes"}},"spec":{},"status":{"allocatable":{"cpu":"16","memory":"64Gi"},"conditions":[{"type":"Ready","status":"True"}]}},
		{"metadata":{"name":"small","labels":{"nullify.io/pool":"small"}},"spec":{},"status":{"allocatable":{"cpu":"1","memory":"8Gi"},"conditions":[{"type":"Ready","status":"True"}]}}]}`
	tests := []struct {
		name         string
		nodeSelector map[string]string
		wantInstall  string
		wantUpgrade  string
	}{
		{name: "the sandbox pool takes every size", nodeSelector: map[string]string{"nullify.io/pool": "sandboxes"}, wantInstall: statusPass, wantUpgrade: statusPass},
		{name: "nodes too small for the smallest sandbox fail an install and warn on an upgrade", nodeSelector: map[string]string{"nullify.io/pool": "small"}, wantInstall: statusFail, wantUpgrade: statusWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*version --output=json*", out: `{"serverVersion":{"major":"1","minor":"31","gitVersion":"v1.31.0"}}`},
				{match: "kubectl*get nodes *", out: nodes},
				{match: "kubectl*get pods *", out: `{"items":[]}`},
			})
			r := &report{table: true}
			values := &chartValues{}
			values.Advanced.Jobs.Sandbox.NodeSelector, values.Advanced.Jobs.Sandbox.MinimumCPU = tt.nodeSelector, "2"
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			preflight(t.Context(), k, values, r)

			at := slices.IndexFunc(r.results, func(result checkResult) bool { return result.check == sandboxCapacityCheck })
			require.GreaterOrEqual(t, at, 0)
			require.Equal(t, tt.wantInstall, r.results[at].status)
			require.Equal(t, tt.wantUpgrade, reviseUpgrade(t.Context(), k)(r.results[at]).status)
		})
	}
}

func TestCheckSandboxCapacityReadsTheSandboxScheduling(t *testing.T) {
	const nodes = `{"items":[{"metadata":{"name":"large","labels":{"nullify.io/pool":"sandboxes"}},"spec":{},"status":{"allocatable":{"cpu":"16","memory":"64Gi"},"conditions":[{"type":"Ready","status":"True"}]}},
		{"metadata":{"name":"small"},"spec":{},"status":{"allocatable":{"cpu":"16","memory":"16Gi"},"conditions":[{"type":"Ready","status":"True"}]}}]}`
	tests := []struct {
		name         string
		nodeSelector map[string]string
		headroom     map[string]scalar
		want         checkResult
	}{
		{name: "the sandbox pool", nodeSelector: map[string]string{"nullify.io/pool": "sandboxes"},
			want: checkResult{check: sandboxCapacityCheck, status: statusPass, detail: "a sandbox node takes every sandbox size, up to 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage (large has 16.0 CPU, 64.0 GiB memory free)"}},
		{name: "the headroom of the values", nodeSelector: map[string]string{"nullify.io/pool": "sandboxes"}, headroom: map[string]scalar{"cpu": "1", "memory": "1Gi", "ephemeral-storage": "5Gi"},
			want: checkResult{check: sandboxCapacityCheck, status: statusPass, detail: "a sandbox node takes every sandbox size, up to 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage (large has 15.0 CPU, 63.0 GiB memory free)"}},
		{name: "a selector that matches no node only warns", nodeSelector: map[string]string{"nullify.io/pool": "gpu"},
			want: checkResult{check: sandboxCapacityCheck, status: statusWarn,
				detail: "no Ready node accepts the sandbox Pods now (advanced.jobs.sandbox.nodeSelector and tolerations)",
				fix: "when no node autoscaler adds them: add sandbox nodes with at least 8.0 CPU, 36.0 GiB memory, 150 GiB ephemeral storage allocatable after advanced.jobs.sandbox.nodeHeadroom and their DaemonSets (for example 16 vCPU, 64 GiB and a 200 GB disk), " +
					"and select them with advanced.jobs.sandbox.nodeSelector and tolerations (sizing.md)"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl get nodes *", out: nodes}, {match: "kubectl get pods *", out: `{"items":[]}`}})
			r := &report{table: true}
			values := &chartValues{}
			values.Advanced.Jobs.Sandbox.NodeSelector, values.Advanced.Jobs.Sandbox.NodeHeadroom = tt.nodeSelector, tt.headroom
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

			checkSandboxCapacity(t.Context(), k, values, r)

			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}
