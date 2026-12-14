package operator

import (
	"bytes"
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
	require.Equal(t, resources{milliCPU: 2*750 + 1000, memory: 2*(1<<30+256<<20) + 2<<30}, got.total)
	require.Len(t, got.workloads, 2)
	require.Equal(t, "nullify-api", got.workloads[0].name)
	require.Equal(t, resources{milliCPU: 750, memory: 1<<30 + 256<<20}, got.workloads[0].perPod)
	require.Equal(t, "nullify-postgresql", got.workloads[1].name)
	require.Equal(t, resources{milliCPU: 1000, memory: 2 << 30}, got.workloads[1].perPod)
}

func TestCapacityResult(t *testing.T) {
	demand := workloadDemand{total: resources{milliCPU: 4000, memory: 8 << 30}}
	postgresql := workload{name: "nullify-postgresql", perPod: resources{milliCPU: 1000, memory: 2 << 30}}
	tests := []struct {
		name       string
		capacity   nodeCapacity
		others     resources
		wantStatus string
		wantDetail string
	}{
		{name: "room to spare", capacity: nodeCapacity{nodes: 3, allocatable: resources{12000, 48 << 30}}, wantStatus: statusPass,
			wantDetail: "the release requests 4.0 CPU, 8.0 GiB memory of 12.0 CPU, 48.0 GiB memory free on 3 nodes (task Jobs and DaemonSets not counted)"},
		{name: "the others leave too little CPU only warns", capacity: nodeCapacity{nodes: 1, allocatable: resources{4500, 16 << 30}}, others: resources{milliCPU: 2000}, wantStatus: statusWarn,
			wantDetail: "the release requests 4.0 CPU, 8.0 GiB memory; 1 current nodes have 2.5 CPU, 16.0 GiB memory free after the other Pods; " + autoscalerNote},
		{name: "a Pod larger than each node only warns", capacity: nodeCapacity{nodes: 3, allocatable: resources{12000, 48 << 30}, unplaced: &postgresql}, wantStatus: statusWarn,
			wantDetail: "one Pod of nullify-postgresql requests 1.0 CPU, 2.0 GiB memory, and no current node both accepts it (nodeSelector and tolerations) and has that much allocatable; " + autoscalerNote},
		{name: "no node, as on Fargate or a scaled-to-zero pool, only warns", capacity: nodeCapacity{}, wantStatus: statusWarn,
			wantDetail: "no Ready node accepts the Pods of the release now (every node is cordoned, not Ready, tainted or excluded by nodeSelector); " + autoscalerNote},
		{name: "a fit with no room for Jobs", capacity: nodeCapacity{nodes: 1, allocatable: resources{4400, 16 << 30}}, wantStatus: statusWarn,
			wantDetail: "the release requests 4.0 CPU, 8.0 GiB memory of 4.4 CPU, 16.0 GiB memory free on 1 nodes, with no room left for task Jobs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := capacityResult(demand, tt.capacity, tt.others)

			require.Equal(t, tt.wantStatus, got.status)
			require.Equal(t, tt.wantDetail, got.detail)
		})
	}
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
		name         string
		workloads    []workload
		wantNodes    int
		wantAlloc    resources
		wantUsable   map[string]bool
		wantUnplaced *workload
	}{
		{name: "no workloads use the untainted Ready nodes", wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}},
		{name: "a dedicated pool counts for the workload that selects and tolerates it",
			workloads: []workload{api, database}, wantNodes: 4, wantAlloc: resources{milliCPU: 31500, memory: 90 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true, "db": true}},
		{name: "one node with the most CPU and another with the most memory do not place a Pod that fits neither",
			workloads: []workload{{name: "big", perPod: resources{milliCPU: 8000, memory: 8 << 30}}}, wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}, wantUnplaced: &workload{name: "big", perPod: resources{milliCPU: 8000, memory: 8 << 30}}},
		{name: "a selector that matches no node leaves the workload unplaced",
			workloads: []workload{api, {name: "gpu", pod: podSpec{NodeSelector: map[string]string{"gpu": "true"}}}}, wantNodes: 3, wantAlloc: resources{milliCPU: 23500, memory: 26 << 30},
			wantUsable: map[string]bool{"plain": true, "prefer": true, "wide": true}, wantUnplaced: &workload{name: "gpu", pod: podSpec{NodeSelector: map[string]string{"gpu": "true"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := schedulableCapacity(decodeJSON[nodeList](t, nodes), tt.workloads)

			require.NoError(t, err)
			require.Equal(t, tt.wantNodes, got.nodes)
			require.Equal(t, tt.wantAlloc, got.allocatable)
			require.Equal(t, tt.wantUsable, got.usable)
			require.Equal(t, tt.wantUnplaced, got.unplaced)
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
		wantStatus map[string]string
		wantDetail string
	}{
		{name: "a node that the release tolerates is usable and a pressured node it cannot use only warns",
			nodes:      nodes(""),
			pods:       `{"items":[]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, "node capacity": statusPass},
			wantDetail: "the release requests 3.0 CPU, 4.0 GiB memory of 8.0 CPU, 32.0 GiB memory free on 2 nodes (task Jobs and DaemonSets not counted)"},
		{name: "others count only on usable nodes, and not Pending or unscheduled Pods",
			nodes: nodes(""),
			pods: `{"items":[
				{"metadata":{},"spec":{"nodeName":"n3","containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Pending"}},
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"8"}}}]},"status":{"phase":"Pending"}},
				{"metadata":{},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"cpu":"1"}}}]},"status":{"phase":"Running"}}]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, "node capacity": statusPass},
			wantDetail: "the release requests 3.0 CPU, 4.0 GiB memory of 7.0 CPU, 32.0 GiB memory free on 2 nodes (task Jobs and DaemonSets not counted)"},
		{name: "task Job Pods of the release do not count and a shortfall only warns",
			nodes: nodes(""),
			pods: `{"items":[
				{"metadata":{"labels":{"nullify.io/job-owner":"nullify"}},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"cpu":"4"}}}]},"status":{"phase":"Running"}},
				{"metadata":{},"spec":{"nodeName":"n2","containers":[{"resources":{"requests":{"cpu":"6"}}}]},"status":{"phase":"Running"}}]}`,
			wantStatus: map[string]string{"node pressure": statusWarn, "node capacity": statusWarn},
			wantDetail: "the release requests 3.0 CPU, 4.0 GiB memory; 2 current nodes have 2.0 CPU, 32.0 GiB memory free after the other Pods; " + autoscalerNote},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl get nodes *", out: tt.nodes}, {match: "kubectl get pods *", out: tt.pods}})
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
