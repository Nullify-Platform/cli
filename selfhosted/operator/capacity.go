package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
)

// resources is an amount of CPU in millicores and memory in bytes.
type resources struct {
	milliCPU int64
	memory   int64
}

func (a resources) plus(b resources) resources {
	return resources{a.milliCPU + b.milliCPU, a.memory + b.memory}
}

func (a resources) minus(b resources) resources {
	return resources{a.milliCPU - b.milliCPU, a.memory - b.memory}
}

func (a resources) times(count int64) resources {
	return resources{a.milliCPU * count, a.memory * count}
}

func (a resources) fitsIn(b resources) bool {
	return a.milliCPU <= b.milliCPU && a.memory <= b.memory
}

func (a resources) String() string {
	return fmt.Sprintf("%.1f CPU, %.1f GiB memory", float64(a.milliCPU)/1000, float64(a.memory)/(1<<30))
}

// quantityUnit is a suffix of a Kubernetes quantity: value*multiply/divide is
// the amount in millicores or bytes.
type quantityUnit struct {
	suffix           string
	multiply, divide float64
}

var (
	cpuUnits    = []quantityUnit{{"m", 1, 1}, {"u", 1, 1e3}, {"n", 1, 1e6}, {"", 1e3, 1}}
	memoryUnits = []quantityUnit{
		{"Ki", 1 << 10, 1}, {"Mi", 1 << 20, 1}, {"Gi", 1 << 30, 1}, {"Ti", 1 << 40, 1}, {"Pi", 1 << 50, 1}, {"Ei", 1 << 60, 1},
		{"m", 1, 1e3}, {"k", 1e3, 1}, {"K", 1e3, 1}, {"M", 1e6, 1}, {"G", 1e9, 1}, {"T", 1e12, 1}, {"P", 1e15, 1}, {"E", 1e18, 1}, {"", 1, 1},
	}
)

// parseCPU parses a CPU quantity such as 200m, 2 or 0.5 into millicores.
func parseCPU(quantity string) (int64, error) { return parseQuantity(quantity, cpuUnits) }

// parseMemory parses a memory quantity such as 512Mi, 4G or 1048576 into
// bytes. Kubernetes stores 0.1Gi as 107374182400m.
func parseMemory(quantity string) (int64, error) { return parseQuantity(quantity, memoryUnits) }

// parseQuantity rounds a part of a millicore or byte up, as Kubernetes does.
func parseQuantity(quantity string, units []quantityUnit) (int64, error) {
	unit := units[slices.IndexFunc(units, func(u quantityUnit) bool { return strings.HasSuffix(quantity, u.suffix) })]
	value, err := strconv.ParseFloat(strings.TrimSuffix(quantity, unit.suffix), 64)
	return int64(math.Ceil(value * unit.multiply / unit.divide)), err
}

// requestsOf converts the requests map of a container into resources.
func requestsOf(requests map[string]string) (resources, error) {
	var total resources
	var err error
	if quantity := requests["cpu"]; quantity != "" {
		if total.milliCPU, err = parseCPU(quantity); err != nil {
			return resources{}, fmt.Errorf("decode cpu %q: %w", quantity, err)
		}
	}
	if quantity := requests["memory"]; quantity != "" {
		if total.memory, err = parseMemory(quantity); err != nil {
			return resources{}, fmt.Errorf("decode memory %q: %w", quantity, err)
		}
	}
	return total, nil
}

type podSpec struct {
	NodeName       string            `json:"nodeName" yaml:"nodeName"`
	NodeSelector   map[string]string `json:"nodeSelector" yaml:"nodeSelector"`
	InitContainers []containerSpec   `json:"initContainers" yaml:"initContainers"`
	Containers     []containerSpec   `json:"containers" yaml:"containers"`
	Tolerations    []toleration      `json:"tolerations" yaml:"tolerations"`
}

// accepts reports whether the scheduler can place the Pod on the node by its
// nodeSelector and tolerations. Node affinity is not read.
func (p podSpec) accepts(n node) bool {
	for key, value := range p.NodeSelector {
		if label, ok := n.Metadata.Labels[key]; !ok || label != value {
			return false
		}
	}
	return toleratesAll(p.Tolerations, n.Spec.Taints)
}

type containerSpec struct {
	RestartPolicy string `json:"restartPolicy" yaml:"restartPolicy"`
	Resources     struct {
		Requests map[string]string `json:"requests" yaml:"requests"`
		Limits   map[string]string `json:"limits" yaml:"limits"`
	} `json:"resources" yaml:"resources"`
}

// toleration is a toleration of a Pod.
type toleration struct {
	Key      string `json:"key" yaml:"key"`
	Operator string `json:"operator" yaml:"operator"`
	Value    string `json:"value" yaml:"value"`
	Effect   string `json:"effect" yaml:"effect"`
}

// taint is a taint of a node.
type taint struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Effect string `json:"effect"`
}

func (t toleration) tolerates(taint taint) bool {
	if t.Effect != "" && t.Effect != taint.Effect {
		return false
	}
	if t.Operator == "Exists" {
		return t.Key == "" || t.Key == taint.Key
	}
	return t.Key == taint.Key && t.Value == taint.Value
}

// toleratesAll reports whether the tolerations cover every NoSchedule and
// NoExecute taint of a node.
func toleratesAll(tolerations []toleration, taints []taint) bool {
	for _, taint := range taints {
		if taint.Effect != "NoSchedule" && taint.Effect != "NoExecute" {
			continue
		}
		if !slices.ContainsFunc(tolerations, func(t toleration) bool { return t.tolerates(taint) }) {
			return false
		}
	}
	return true
}

// reserved is what the scheduler reserves for a container: its requests, and
// its limits for a resource with no request.
func (c containerSpec) reserved() (resources, error) {
	merged := map[string]string{}
	for resource, quantity := range c.Resources.Limits {
		merged[resource] = quantity
	}
	for resource, quantity := range c.Resources.Requests {
		merged[resource] = quantity
	}
	return requestsOf(merged)
}

// effectiveRequests is what the scheduler reserves for a Pod: the sum of its
// containers and its native sidecars (init containers with restartPolicy
// Always), or the peak of an init container on top of the sidecars before it
// when that is more.
func (p podSpec) effectiveRequests() (resources, error) {
	var total, sidecars, peak resources
	for _, container := range p.Containers {
		requests, err := container.reserved()
		if err != nil {
			return resources{}, err
		}
		total = total.plus(requests)
	}
	for _, container := range p.InitContainers {
		requests, err := container.reserved()
		if err != nil {
			return resources{}, err
		}
		if container.RestartPolicy == "Always" {
			sidecars = sidecars.plus(requests)
			continue
		}
		running := sidecars.plus(requests)
		peak = resources{max(peak.milliCPU, running.milliCPU), max(peak.memory, running.memory)}
	}
	total = total.plus(sidecars)
	return resources{max(total.milliCPU, peak.milliCPU), max(total.memory, peak.memory)}, nil
}

// workload is a Deployment, StatefulSet or release Job of a rendered
// manifest.
type workload struct {
	name   string
	perPod resources
	pod    podSpec
	// pods is the number of Pods that run at the same time: the replicas,
	// or the parallelism of a Job.
	pods int64
}

// workloadDemand is the requests of the Deployments, StatefulSets and release
// Jobs of a rendered manifest.
type workloadDemand struct {
	total     resources
	workloads []workload
	// cronJobs are the CronJobs, whose Pods the total does not count.
	cronJobs []workload
}

// manifestDemand sums the Pod requests of the Deployments, StatefulSets and
// Jobs of a rendered manifest, times their replicas or parallelism. The Jobs
// are the release Jobs that run next to the workloads, such as the first
// vulnerability data import, which helm and the matcher wait for. Hook Jobs
// run before the workloads and end; DaemonSets and task Jobs are not counted,
// and the CronJobs are apart.
func manifestDemand(manifest string) (workloadDemand, error) {
	type manifestWorkload struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name        string            `yaml:"name"`
			Annotations map[string]string `yaml:"annotations"`
		} `yaml:"metadata"`
		Spec struct {
			Replicas    *int64 `yaml:"replicas"`
			Parallelism *int64 `yaml:"parallelism"`
			Template    struct {
				Spec podSpec `yaml:"spec"`
			} `yaml:"template"`
			JobTemplate struct {
				Spec struct {
					Template struct {
						Spec podSpec `yaml:"spec"`
					} `yaml:"template"`
				} `yaml:"spec"`
			} `yaml:"jobTemplate"`
		} `yaml:"spec"`
	}
	objects, err := decodeManifest[manifestWorkload](manifest)
	if err != nil {
		return workloadDemand{}, err
	}
	var demand workloadDemand
	for _, object := range objects {
		pods := object.Spec.Replicas
		switch {
		case object.Kind == "Deployment" || object.Kind == "StatefulSet":
		case object.Kind == "Job" && object.Metadata.Annotations["helm.sh/hook"] == "":
			pods = object.Spec.Parallelism
		case object.Kind == "CronJob":
			pod := object.Spec.JobTemplate.Spec.Template.Spec
			perPod, err := pod.effectiveRequests()
			if err != nil {
				return workloadDemand{}, fmt.Errorf("CronJob %s: %w", object.Metadata.Name, err)
			}
			demand.cronJobs = append(demand.cronJobs, workload{name: object.Metadata.Name, perPod: perPod, pod: pod, pods: 1})
			continue
		default:
			continue
		}
		perPod, err := object.Spec.Template.Spec.effectiveRequests()
		if err != nil {
			return workloadDemand{}, fmt.Errorf("%s %s: %w", object.Kind, object.Metadata.Name, err)
		}
		count := int64(1)
		if pods != nil {
			count = *pods
		}
		demand.total = demand.total.plus(perPod.times(count))
		demand.workloads = append(demand.workloads, workload{name: object.Metadata.Name, perPod: perPod, pod: object.Spec.Template.Spec, pods: count})
	}
	return demand, nil
}

// node is a node of the cluster.
type node struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Unschedulable bool    `json:"unschedulable"`
		Taints        []taint `json:"taints"`
		ProviderID    string  `json:"providerID"`
	} `json:"spec"`
	Status struct {
		Allocatable map[string]string `json:"allocatable"`
		Conditions  []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

// ready reports whether the node is Ready.
func (n node) ready() bool {
	for _, condition := range n.Status.Conditions {
		if condition.Type == "Ready" && condition.Status == "True" {
			return true
		}
	}
	return false
}

type nodeList struct {
	Items []node `json:"items"`
}

// nodeCapacity is what the schedulable nodes offer to the release.
type nodeCapacity struct {
	nodes       int
	allocatable resources
	usable      map[string]bool
	// schedulable are the usable nodes with their allocatable resources.
	schedulable []schedulableNode
}

// schedulableNode is a Ready, uncordoned node that accepts at least one
// workload of the release.
type schedulableNode struct {
	node        node
	allocatable resources
}

// schedulableCapacity sums the allocatable resources of the Ready, uncordoned
// nodes that accept at least one workload of the release by its own
// nodeSelector and tolerations. With no workloads, a node accepts the release
// when it has no NoSchedule or NoExecute taint.
func schedulableCapacity(list nodeList, workloads []workload) (nodeCapacity, error) {
	capacity := nodeCapacity{usable: map[string]bool{}}
	if len(workloads) == 0 {
		workloads = []workload{{}}
	}

	for _, n := range list.Items {
		if n.Spec.Unschedulable || !n.ready() {
			continue
		}
		allocatable, err := requestsOf(n.Status.Allocatable)
		if err != nil {
			return nodeCapacity{}, fmt.Errorf("node %s: %w", n.Metadata.Name, err)
		}
		if !slices.ContainsFunc(workloads, func(w workload) bool { return w.pod.accepts(n) }) {
			continue
		}
		capacity.nodes++
		capacity.usable[n.Metadata.Name] = true
		capacity.allocatable = capacity.allocatable.plus(allocatable)
		capacity.schedulable = append(capacity.schedulable, schedulableNode{node: n, allocatable: allocatable})
	}
	return capacity, nil
}

// ownerReference names the object that owns another object.
type ownerReference struct {
	Kind string `json:"kind"`
	UID  string `json:"uid"`
}

type requestedPods struct {
	Items []struct {
		Metadata struct {
			Labels          map[string]string `json:"labels"`
			Annotations     map[string]string `json:"annotations"`
			OwnerReferences []ownerReference  `json:"ownerReferences"`
		} `json:"metadata"`
		Spec   podSpec `json:"spec"`
		Status struct {
			Phase string `json:"phase"`
		} `json:"status"`
	} `json:"items"`
}

// othersRequested sums the requests of the Pods that do not belong to the
// release and that run on a usable node: the release replaces its own, and
// its task Jobs (label nullify.io/job-owner) end. A Pending, finished or
// unscheduled Pod holds nothing of the nodes. A nil usable set counts every
// node.
func othersRequested(list requestedPods, release string, usable map[string]bool) (resources, error) {
	others, _, err := othersByNode(list, release, usable)
	if err != nil {
		return resources{}, err
	}
	var total resources
	for _, requests := range others {
		total = total.plus(requests)
	}
	return total, nil
}

// othersByNode is othersRequested by node name, with the requests of the
// DaemonSet Pods by node apart: a new node runs those too.
func othersByNode(list requestedPods, release string, usable map[string]bool) (others, daemons map[string]resources, err error) {
	others, daemons = map[string]resources{}, map[string]resources{}
	for _, pod := range list.Items {
		if pod.Status.Phase == "Pending" || pod.Status.Phase == "Succeeded" || pod.Status.Phase == "Failed" {
			continue
		}
		if pod.Metadata.Labels["app.kubernetes.io/instance"] == release || pod.Metadata.Labels[jobOwnerLabel] == release {
			continue
		}
		if pod.Spec.NodeName == "" || (usable != nil && !usable[pod.Spec.NodeName]) {
			continue
		}
		requests, err := pod.Spec.effectiveRequests()
		if err != nil {
			return nil, nil, err
		}
		others[pod.Spec.NodeName] = others[pod.Spec.NodeName].plus(requests)
		if slices.ContainsFunc(pod.Metadata.OwnerReferences, func(o ownerReference) bool { return o.Kind == "DaemonSet" }) {
			daemons[pod.Spec.NodeName] = daemons[pod.Spec.NodeName].plus(requests)
		}
	}
	return others, daemons, nil
}

// pendingPod is a Pod of the release that no current node has room for.
type pendingPod struct {
	workload *workload
}

// placement is where the Pods of the release go on the current nodes, first
// fit by size, and what the Pods that do not fit need.
type placement struct {
	// pending are the Pods with no room on a node that accepts them.
	pending []pendingPod
	// addNodes is the number of nodes like template that give the pending
	// Pods room, after the DaemonSet Pods of such a node.
	addNodes int
	template *schedulableNode
	// tooLarge are the workloads whose Pod is larger than an empty node like
	// the largest node that accepts it, or that no node accepts.
	tooLarge []string
	// free is what each usable node has left after the Pods.
	free []resources
}

// cronJobRoomResult warns about the CronJobs whose Pod no node can take next
// to the release. Such a Pod stays Pending until a node has room. It names the
// largest one.
func cronJobRoomResult(cronJobs []workload, capacity nodeCapacity, plan placement) (checkResult, bool) {
	var blocked []string
	var largest *workload
	for i := range cronJobs {
		job := &cronJobs[i]
		if firstFit(job, capacity.schedulable, plan.free) >= 0 {
			continue
		}
		blocked = append(blocked, job.name)
		if largest == nil || job.perPod.milliCPU > largest.perPod.milliCPU {
			largest = job
		}
	}
	if largest == nil {
		return checkResult{}, false
	}

	var most resources
	for i, n := range capacity.schedulable {
		if largest.pod.accepts(n.node) && plan.free[i].milliCPU > most.milliCPU {
			most = plan.free[i]
		}
	}
	detail := fmt.Sprintf("no node has room for a Pod of CronJob %s next to the release: it requests %s, and the node with the most free CPU that accepts it has %s", largest.name, largest.perPod, most)
	if len(blocked) > 1 {
		detail += fmt.Sprintf(". %d CronJobs have this problem: %s", len(blocked), strings.Join(blocked, ", "))
	}
	return checkResult{check: "cron job capacity", status: statusWarn, detail: detail,
		fix: "add a node with that much free CPU and memory, or the Pod stays Pending until one has room (sizing.md)"}, true
}

// placeRelease places each Pod of the release, largest first, on the first
// usable node that accepts it and has room after the other Pods (others by
// node). Then it counts the nodes like the largest accepting node that the
// Pods with no room need.
func placeRelease(workloads []workload, capacity nodeCapacity, others, daemons map[string]resources) placement {
	var pods []*workload
	for i := range workloads {
		for range max(workloads[i].pods, 1) {
			pods = append(pods, &workloads[i])
		}
	}
	slices.SortStableFunc(pods, func(a, b *workload) int {
		if a.perPod.milliCPU != b.perPod.milliCPU {
			return int(b.perPod.milliCPU - a.perPod.milliCPU)
		}
		return int((b.perPod.memory - a.perPod.memory) >> 20)
	})

	free := make([]resources, len(capacity.schedulable))
	for i, n := range capacity.schedulable {
		free[i] = n.allocatable.minus(others[n.node.Metadata.Name])
	}
	var result placement
	for _, pod := range pods {
		if i := firstFit(pod, capacity.schedulable, free); i >= 0 {
			free[i] = free[i].minus(pod.perPod)
			continue
		}
		result.pending = append(result.pending, pendingPod{workload: pod})
	}

	result.free = free

	var added []schedulableNode
	var addedFree []resources
	for _, pod := range result.pending {
		template := largestAccepting(pod.workload, capacity.schedulable)
		if template == nil {
			result.tooLarge = appendNew(result.tooLarge, pod.workload.name)
			continue
		}
		empty := template.allocatable.minus(daemons[template.node.Metadata.Name])
		if !pod.workload.perPod.fitsIn(empty) {
			result.tooLarge = appendNew(result.tooLarge, pod.workload.name)
			continue
		}
		if i := firstFit(pod.workload, added, addedFree); i >= 0 {
			addedFree[i] = addedFree[i].minus(pod.workload.perPod)
			continue
		}
		added = append(added, *template)
		addedFree = append(addedFree, empty.minus(pod.workload.perPod))
		if result.template == nil || template.allocatable.milliCPU > result.template.allocatable.milliCPU {
			result.template = template
		}
	}
	result.addNodes = len(added)
	return result
}

// firstFit returns the index of the first node that accepts the Pod and has
// room for it, or -1.
func firstFit(pod *workload, nodes []schedulableNode, free []resources) int {
	for i, n := range nodes {
		if pod.pod.accepts(n.node) && pod.perPod.fitsIn(free[i]) {
			return i
		}
	}
	return -1
}

// largestAccepting returns the node with the most allocatable CPU that
// accepts the Pod, or nil.
func largestAccepting(pod *workload, nodes []schedulableNode) *schedulableNode {
	var largest *schedulableNode
	for i, n := range nodes {
		if !pod.pod.accepts(n.node) {
			continue
		}
		if largest == nil || n.allocatable.milliCPU > largest.allocatable.milliCPU ||
			(n.allocatable.milliCPU == largest.allocatable.milliCPU && n.allocatable.memory > largest.allocatable.memory) {
			largest = &nodes[i]
		}
	}
	return largest
}

func appendNew(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}

// pendingSummary names the Pods with no room, at most five, with their
// requests.
func (p placement) pendingSummary() string {
	counts := map[string]int{}
	var names []string
	for _, pod := range p.pending {
		if counts[pod.workload.name] == 0 {
			names = append(names, pod.workload.name)
		}
		counts[pod.workload.name]++
	}
	var parts []string
	for _, n := range names[:min(len(names), 5)] {
		var w *workload
		for _, pod := range p.pending {
			if pod.workload.name == n {
				w = pod.workload
				break
			}
		}
		part := fmt.Sprintf("%s (%s)", n, w.perPod)
		if counts[n] > 1 {
			part = fmt.Sprintf("%d Pods of %s (%s each)", counts[n], n, w.perPod)
		}
		parts = append(parts, part)
	}
	if len(names) > 5 {
		parts = append(parts, fmt.Sprintf("and %d more", len(names)-5))
	}
	return strings.Join(parts, ", ")
}

// nodeAutoscaler names what adds nodes for Pending Pods in the cluster, or
// returns "" when the CLI finds nothing: --node-autoscaler, EKS Fargate
// nodes, the Karpenter NodePool API (also EKS Auto Mode and AKS node
// autoprovisioning), the status ConfigMap that cluster-autoscaler writes
// (also the managed autoscalers of GKE and AKS), or a cluster-autoscaler
// Deployment.
func nodeAutoscaler(ctx context.Context, k *kube, nodes nodeList) string {
	if k.nodeAutoscaler {
		return "the node autoscaler of --node-autoscaler"
	}
	for _, n := range nodes.Items {
		if n.Metadata.Labels["eks.amazonaws.com/compute-type"] == "fargate" {
			return "EKS Fargate"
		}
	}
	if out, err := k.kubectl(ctx, "get", "crd", "nodepools.karpenter.sh", "-o", "name", "--ignore-not-found"); err == nil && strings.TrimSpace(string(out)) != "" {
		return "Karpenter (or EKS Auto Mode, AKS node autoprovisioning)"
	}
	if out, err := k.kubectl(ctx, "--namespace", "kube-system", "get", "configmap", "cluster-autoscaler-status", "-o", "name", "--ignore-not-found"); err == nil && strings.TrimSpace(string(out)) != "" {
		return "cluster-autoscaler"
	}
	var deployments struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := k.getAny(ctx, &deployments, "deployments", "--all-namespaces"); err == nil {
		for _, d := range deployments.Items {
			if strings.Contains(d.Metadata.Name, "cluster-autoscaler") {
				return "cluster-autoscaler"
			}
		}
	}
	return ""
}

// capacityResult judges whether the Pods of the release fit the current
// nodes. A Pod with no room stays Pending, and helm and the vulnerability
// matcher wait for the release Jobs, so the install never ends. With no node
// autoscaler that is a failure, which names the nodes to add; with one it
// warns.
func capacityResult(demand workloadDemand, capacity nodeCapacity, others resources, plan placement, autoscaler string) checkResult {
	const check = "node capacity"
	free := capacity.allocatable.minus(others)
	status, override := statusFail, " If a node autoscaler adds nodes for Pending Pods, pass --node-autoscaler."
	if autoscaler != "" {
		status, override = statusWarn, ""
	}
	waits := "; helm and the vulnerability matcher wait for them, so the install does not end"
	switch {
	case capacity.nodes == 0:
		detail := "no Ready node accepts the Pods of the release now (every node is cordoned, not Ready, tainted or excluded by nodeSelector)"
		if autoscaler != "" {
			detail += "; " + autoscaler + " must add nodes for them"
		}
		return checkResult{check: check, status: status, detail: detail,
			fix: "kubectl get nodes; add nodes, or set the tolerations and nodeSelector in advanced.workloadDefaults (sizing.md)." + override}
	case len(plan.pending) > 0:
		detail := fmt.Sprintf("no current node has room for %s, after the other Pods%s", plan.pendingSummary(), waits)
		var fixes []string
		if plan.addNodes > 0 {
			t := plan.template
			fixes = append(fixes, fmt.Sprintf("add %d %s like %s (%s allocatable)", plan.addNodes, plural(plan.addNodes, "node", "nodes"), t.node.Metadata.Name, t.allocatable))
		}
		if len(plan.tooLarge) > 0 {
			fixes = append(fixes, fmt.Sprintf("add a larger node that accepts %s, or lower advanced.<component>.resources.requests", strings.Join(plan.tooLarge, ", ")))
		}
		if autoscaler != "" {
			detail += fmt.Sprintf("; %s must add them", autoscaler)
		}
		return checkResult{check: check, status: status, detail: detail,
			fix: strings.Join(fixes, "; ") + " (sizing.md)." + override}
	case demand.total.milliCPU*100 > free.milliCPU*85 || demand.total.memory*100 > free.memory*85:
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("the release requests %s of %s free on %d nodes, with no room left for task Jobs", demand.total, free, capacity.nodes),
			fix:    "add nodes before the first scans (sizing.md)"}
	}
	return checkResult{check: check, status: statusPass,
		detail: fmt.Sprintf("the release requests %s of %s free on %d nodes (task Jobs not counted)", demand.total, free, capacity.nodes)}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// nodePressureResult fails when a node that the release can use reports
// memory, disk or PID pressure: the kubelet then evicts Pods and refuses new
// ones. Pressure on a node that the release cannot use is a warning. A nil
// usable set treats every node as usable.
func nodePressureResult(list nodeList, usable map[string]bool) checkResult {
	var pressured, ignored []string
	for _, node := range list.Items {
		for _, condition := range node.Status.Conditions {
			if strings.HasSuffix(condition.Type, "Pressure") && condition.Status == "True" {
				entry := node.Metadata.Name + " " + condition.Type
				if usable == nil || usable[node.Metadata.Name] {
					pressured = append(pressured, entry)
				} else {
					ignored = append(ignored, entry)
				}
			}
		}
	}
	switch {
	case len(pressured) > 0:
		return checkResult{check: "node pressure", status: statusFail, detail: strings.Join(pressured, ", ") + ": the kubelet evicts Pods and refuses new ones",
			fix: "free disk or memory on the node (kubectl describe node), or add nodes; image and log growth fill the disk first"}
	case len(ignored) > 0:
		return checkResult{check: "node pressure", status: statusWarn, detail: strings.Join(ignored, ", ") + ": the release cannot use these nodes (cordoned, not Ready or tainted), so its Pods are not at risk",
			fix: "free disk or memory on the node (kubectl describe node) before you open it to the release"}
	}
	return checkResult{check: "node pressure", status: statusPass, detail: "no node reports memory, disk or PID pressure"}
}

// checkCapacity checks that no node is under pressure and places the Pods of
// the planned release, with its release Jobs, on the current nodes. With
// no rendered manifest (doctor of an installed release without values files)
// it checks only node pressure.
func checkCapacity(ctx context.Context, k *kube, values *chartValues, r *report) {
	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		r.warn("node capacity", err.Error())
		return
	}
	if values.manifest == "" {
		r.add(nodePressureResult(nodes, nil))
		return
	}
	demand, err := manifestDemand(values.manifest)
	if err != nil {
		r.add(nodePressureResult(nodes, nil))
		r.warn("node capacity", err.Error())
		return
	}
	capacity, err := schedulableCapacity(nodes, demand.workloads)
	if err != nil {
		r.add(nodePressureResult(nodes, nil))
		r.warn("node capacity", err.Error())
		return
	}
	r.add(nodePressureResult(nodes, capacity.usable))
	var pods requestedPods
	if err := k.getAny(ctx, &pods, "pods", "--all-namespaces"); err != nil {
		r.warn("node capacity", err.Error())
		return
	}
	byNode, daemons, err := othersByNode(pods, k.release, capacity.usable)
	if err != nil {
		r.warn("node capacity", err.Error())
		return
	}
	var others resources
	for _, requests := range byNode {
		others = others.plus(requests)
	}
	plan := placeRelease(demand.workloads, capacity, byNode, daemons)
	r.add(capacityResult(demand, capacity, others, plan, nodeAutoscaler(ctx, k, nodes)))
	diskResult, err := nodeDiskResult(values, nodes, demand.workloads)
	if err != nil {
		r.warn(nodeDiskCheck, err.Error())
	} else {
		r.add(diskResult)
	}
	if len(plan.pending) > 0 {
		return
	}
	if result, blocked := cronJobRoomResult(demand.cronJobs, capacity, plan); blocked {
		r.add(result)
	}
}

const nodeDiskCheck = "node disk"

// nodeImageRoom is the disk that the images of the release and of its tasks take
// on a node.
const nodeImageRoom = 20 << 30

// nodeDiskResult warns about the nodes whose disk is too small for the images and
// one scratch volume: that of the vulnerability data refresh on a node that
// accepts the Pods of the release, that of a task on a node that accepts the task
// Jobs. These volumes request no disk, so the scheduler does not count them, and
// the kubelet evicts Pods when the disk is full. A node that reports no disk is
// left out.
func nodeDiskResult(values *chartValues, list nodeList, workloads []workload) (checkResult, error) {
	jobs, refresh := values.Advanced.Jobs, values.Advanced.VulnDatabase
	jobScratch, err := parseMemory(cmp.Or(string(jobs.ScratchSize), "0"))
	if err != nil {
		return checkResult{}, fmt.Errorf("advanced.jobs.scratchSize: %w", err)
	}
	refreshScratch := int64(0)
	if refresh.Enabled {
		if refreshScratch, err = parseMemory(cmp.Or(string(refresh.Refresh.Scratch), "0")); err != nil {
			return checkResult{}, fmt.Errorf("advanced.vulnDatabase.refresh.scratch: %w", err)
		}
	}

	job := podSpec{NodeSelector: jobs.NodeSelector, Tolerations: jobs.Tolerations}
	var small []string
	known, largest := 0, int64(0)
	for _, n := range list.Items {
		if n.Spec.Unschedulable || !n.ready() {
			continue
		}
		room, err := sandboxRoomOf(n.Status.Allocatable)
		if err != nil {
			return checkResult{}, fmt.Errorf("node %s: %w", n.Metadata.Name, err)
		}
		platform := slices.ContainsFunc(workloads, func(w workload) bool { return w.pod.accepts(n) })
		tasks := job.accepts(n)
		if room.disk == nil || !platform && !tasks {
			continue
		}
		known++
		scratch := int64(0)
		if platform {
			scratch = refreshScratch
		}
		if tasks {
			scratch = max(scratch, jobScratch)
		}
		if needed := scratch + nodeImageRoom; *room.disk < needed {
			small = append(small, fmt.Sprintf("%s has %s of %s", n.Metadata.Name, gibibytes(*room.disk), gibibytes(needed)))
			largest = max(largest, needed)
		}
	}
	switch {
	case known == 0:
		return checkResult{check: nodeDiskCheck, status: statusNotChecked, detail: "no node reports its ephemeral storage",
			fix: "give each node a disk for the images and one scratch volume (sizing.md)"}, nil
	case len(small) > 0:
		return checkResult{check: nodeDiskCheck, status: statusWarn,
			detail: "the images and one scratch volume need more disk than these nodes have, and a full disk makes the kubelet evict Pods: " + strings.Join(small, ", "),
			fix:    "use nodes with at least " + gibibytes(largest) + " of allocatable ephemeral storage (sizing.md)"}, nil
	}
	return checkResult{check: nodeDiskCheck, status: statusPass, detail: "each node has room for the images and one scratch volume"}, nil
}

func gibibytes(amount int64) string {
	return fmt.Sprintf("%.0f GiB", math.Floor(float64(amount)/(1<<30)))
}

// sandboxRoom is the size of a sandbox Pod, or what a node has for one. A nil
// disk is a node that reports no ephemeral storage: it takes every disk size.
type sandboxRoom struct {
	resources
	disk *int64
}

func (r sandboxRoom) holds(size sandboxRoom) bool {
	return size.fitsIn(r.resources) && (r.disk == nil || size.disk == nil || *size.disk <= *r.disk)
}

func (r sandboxRoom) String() string {
	if r.disk == nil {
		return r.resources.String()
	}
	return r.resources.String() + ", " + gibibytes(*r.disk) + " ephemeral storage"
}

// sandboxRoomOf converts quantities by resource name, such as the allocatable
// of a node, into a sandboxRoom.
func sandboxRoomOf(quantities map[string]string) (sandboxRoom, error) {
	amount, err := requestsOf(quantities)
	if err != nil {
		return sandboxRoom{}, err
	}
	disk, err := parseMemory(cmp.Or(quantities["ephemeral-storage"], "0"))
	if err != nil {
		return sandboxRoom{}, fmt.Errorf("decode ephemeral-storage %q: %w", quantities["ephemeral-storage"], err)
	}
	if disk == 0 {
		return sandboxRoom{resources: amount}, nil
	}
	return sandboxRoom{resources: amount, disk: &disk}, nil
}

func sandboxSize(milliCPU, memoryGiB, diskGiB int64) sandboxRoom {
	return sandboxRoom{resources: resources{milliCPU: milliCPU, memory: memoryGiB << 30}, disk: new(diskGiB << 30)}
}

// sandboxShape is one size of a sandbox Pod, with requests equal to limits,
// and the repositories that the release scans in it.
type sandboxShape struct {
	tier         string
	size         sandboxRoom
	repositories string
}

// sandboxNeeds is what the sandbox launcher asks of the nodes.
type sandboxNeeds struct {
	// pod has the node selector and the tolerations of the values and of the
	// RuntimeClass, which Kubernetes adds to each sandbox Pod.
	pod podSpec
	// overhead is what the RuntimeClass adds to the requests of a Pod.
	overhead sandboxRoom
	// headroom stays free on a node for the DaemonSet and static Pods.
	headroom sandboxRoom
	// smallest is the least that a sandbox gets on a small node.
	smallest sandboxRoom
	// newNode is the allocatable of a node of a pool that can have no nodes, or nil.
	newNode *sandboxRoom
}

// runsSandboxes is false when no enabled product starts a sandbox.
func (v *chartValues) runsSandboxes() bool {
	return v.facts.SandboxesNeeded == nil || *v.facts.SandboxesNeeded
}

// noSandboxes is the detail of a check of the sandboxes that runsSandboxes skips.
const noSandboxes = "no enabled product runs a sandbox"

// readSandboxNeeds reads what the values and the RuntimeClass of the sandboxes
// ask of a node. A class that does not exist adds nothing: checkRuntimeClasses
// reports it.
func readSandboxNeeds(ctx context.Context, k *kube, values *chartValues) (sandboxNeeds, error) {
	sandbox := values.Advanced.Jobs.Sandbox
	needs := sandboxNeeds{pod: podSpec{NodeSelector: sandbox.NodeSelector, Tolerations: sandbox.Tolerations}}
	var err error
	if needs.headroom, err = sandboxRoomOf(quantities(sandbox.NodeHeadroom)); err != nil {
		return needs, fmt.Errorf("advanced.jobs.sandbox.nodeHeadroom: %w", err)
	}
	smallest := maps.Clone(k.catalog().SmallestGuest)
	smallest["cpu"] = string(sandbox.MinimumCPU)
	if needs.smallest, err = sandboxRoomOf(smallest); err != nil {
		return needs, fmt.Errorf("advanced.jobs.sandbox.minimumCPU: %w", err)
	}
	if len(sandbox.NodeSize) > 0 {
		size, err := sandboxRoomOf(quantities(sandbox.NodeSize))
		if err != nil {
			return needs, fmt.Errorf("advanced.jobs.sandbox.nodeSize: %w", err)
		}
		needs.newNode = &size
	}

	class, _ := values.sandboxRuntimeClass(k.catalog())
	if class == "" {
		return needs, nil
	}
	out, err := k.kubectl(ctx, "get", "runtimeclass", class, "--ignore-not-found", "--output=json")
	if err != nil || len(out) == 0 {
		return needs, err
	}
	var object struct {
		Overhead struct {
			PodFixed map[string]string `json:"podFixed"`
		} `json:"overhead"`
		Scheduling struct {
			NodeSelector map[string]string `json:"nodeSelector"`
			Tolerations  []toleration      `json:"tolerations"`
		} `json:"scheduling"`
	}
	if err := json.Unmarshal(out, &object); err != nil {
		return needs, fmt.Errorf("decode RuntimeClass %s: %w", class, err)
	}
	if needs.overhead, err = sandboxRoomOf(object.Overhead.PodFixed); err != nil {
		return needs, fmt.Errorf("overhead of RuntimeClass %s: %w", class, err)
	}
	selector := map[string]string{}
	maps.Copy(selector, object.Scheduling.NodeSelector)
	maps.Copy(selector, sandbox.NodeSelector)
	needs.pod.NodeSelector = selector
	needs.pod.Tolerations = slices.Concat(sandbox.Tolerations, object.Scheduling.Tolerations)
	return needs, nil
}

// quantities returns the resource quantities of the values as text.
func quantities(in map[string]scalar) map[string]string {
	out := map[string]string{}
	for name, quantity := range in {
		out[name] = string(quantity)
	}
	return out
}

// roomOn is what a node with allocatable has for the guest of a sandbox next to
// staying, the requests of its DaemonSet and static Pods.
func (n sandboxNeeds) roomOn(allocatable sandboxRoom, staying resources) sandboxRoom {
	kept := resources{max(staying.milliCPU, n.headroom.milliCPU), max(staying.memory, n.headroom.memory)}
	free := sandboxRoom{resources: allocatable.minus(kept).minus(n.overhead.resources)}
	if allocatable.disk == nil {
		return free
	}
	disk := *allocatable.disk
	for _, taken := range []*int64{n.headroom.disk, n.overhead.disk} {
		if taken != nil {
			disk -= *taken
		}
	}
	free.disk = &disk
	return free
}

// sandboxShapes are the sandbox sizes that a node can cap, from small to
// large.
var sandboxShapes = []sandboxShape{
	{tier: "medium", size: sandboxSize(4000, 16, 100), repositories: "most repositories"},
	{tier: "large", size: sandboxSize(8000, 32, 120),
		repositories: "Maven, Gradle and sbt builds, repositories with more than 50 projects, and inputs of more than 1.5 GiB"},
	{tier: "xlarge", size: sandboxSize(8000, 36, 150),
		repositories: "repositories with more than 200 projects or more than 3 GiB of input"},
}

const sandboxCapacityCheck = "sandbox capacity"

// resident reports whether a Pod stays on its node: a DaemonSet Pod or a
// static (mirror) Pod. Job Pods, sandbox Pods among them, come and go.
func resident(owners []ownerReference, annotations map[string]string) bool {
	_, mirror := annotations["kubernetes.io/config.mirror"]
	return mirror || slices.ContainsFunc(owners, func(o ownerReference) bool { return o.Kind == "DaemonSet" || o.Kind == "Node" })
}

// sandboxFitResult checks the sizes of sandbox Pod that the Ready, uncordoned
// nodes that accept the sandbox Pods can take. The room of a node is its
// allocatable less advanced.jobs.sandbox.nodeHeadroom, which the sandbox launcher
// leaves to the DaemonSet and static Pods, or less the requests of these Pods
// when they are higher, because the scheduler counts them. With no such node,
// one new node of advanced.jobs.sandbox.nodeSize counts. It fails when no node can
// take the smallest sandbox, also with a node autoscaler: the launcher then
// refuses every sandbox before a Pod exists that would add a node. It only warns
// when no node can take a larger tier, with the repositories whose scans then run
// capped, or when no node accepts the sandbox Pods and no size is known.
func sandboxFitResult(list nodeList, pods requestedPods, needs sandboxNeeds) (checkResult, error) {
	allocated := map[string]resources{}
	for _, pod := range pods.Items {
		if pod.Spec.NodeName == "" || pod.Status.Phase == "Succeeded" || pod.Status.Phase == "Failed" {
			continue
		}
		if !resident(pod.Metadata.OwnerReferences, pod.Metadata.Annotations) {
			continue
		}
		requests, err := pod.Spec.effectiveRequests()
		if err != nil {
			return checkResult{}, err
		}
		allocated[pod.Spec.NodeName] = allocated[pod.Spec.NodeName].plus(requests)
	}

	var accepting []string
	usable, fits := false, make([]bool, len(sandboxShapes))
	judge := func(name string, free sandboxRoom) {
		accepting = append(accepting, fmt.Sprintf("%s has %s free", name, free))
		usable = usable || free.holds(needs.smallest)
		for i, shape := range sandboxShapes {
			fits[i] = fits[i] || free.holds(shape.size)
		}
	}
	for _, n := range list.Items {
		if n.Spec.Unschedulable || !n.ready() || !needs.pod.accepts(n) {
			continue
		}
		allocatable, err := sandboxRoomOf(n.Status.Allocatable)
		if err != nil {
			return checkResult{}, fmt.Errorf("node %s: %w", n.Metadata.Name, err)
		}
		judge(n.Metadata.Name, needs.roomOn(allocatable, allocated[n.Metadata.Name]))
	}
	if len(accepting) == 0 && needs.newNode != nil {
		judge("a new node of advanced.jobs.sandbox.nodeSize", needs.roomOn(*needs.newNode, resources{}))
	}

	addNodes := func(size sandboxRoom, example string) string {
		return fmt.Sprintf("add sandbox nodes with at least %s allocatable after advanced.jobs.sandbox.nodeHeadroom and their DaemonSets (for example %s), and select them with advanced.jobs.sandbox.nodeSelector and tolerations (sizing.md)", size, example)
	}
	largest := sandboxShapes[len(sandboxShapes)-1].size
	fix := addNodes(largest, "16 vCPU, 64 GiB and a 200 GB disk")
	nodes := strings.Join(accepting, "; ")
	var missing []string
	for i, shape := range sandboxShapes {
		if !fits[i] {
			missing = append(missing, fmt.Sprintf("the %s sandbox (%s) for %s", shape.tier, shape.size, shape.repositories))
		}
	}
	switch {
	case len(accepting) == 0:
		return checkResult{check: sandboxCapacityCheck, status: statusWarn,
			detail: "no Ready node accepts the sandbox Pods now (advanced.jobs.sandbox.nodeSelector and tolerations)",
			fix:    "when no node autoscaler adds them: " + fix}, nil
	case !usable:
		return checkResult{check: sandboxCapacityCheck, status: statusFail,
			detail: fmt.Sprintf("no sandbox node can take the smallest sandbox (%s), so the release refuses every sandbox and the scans that need one do not run (%s)", needs.smallest, nodes),
			fix:    addNodes(needs.smallest, "4 vCPU, 16 GiB and a 100 GB disk")}, nil
	case len(missing) > 0:
		return checkResult{check: sandboxCapacityCheck, status: statusWarn,
			detail: fmt.Sprintf("no sandbox node can take %s; their scans run capped to the largest sandbox node, slower, and can run out of memory or disk (%s)", strings.Join(missing, ", nor "), nodes),
			fix:    fix}, nil
	}
	return checkResult{check: sandboxCapacityCheck, status: statusPass,
		detail: fmt.Sprintf("a sandbox node takes every sandbox size, up to %s (%s)", largest, nodes)}, nil
}

// checkSandboxCapacity checks which sizes of sandbox Pod the nodes can take.
func checkSandboxCapacity(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !values.runsSandboxes() {
		r.skip(sandboxCapacityCheck, noSandboxes)
		return
	}
	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		r.warn(sandboxCapacityCheck, err.Error())
		return
	}
	var pods requestedPods
	if err := k.getAny(ctx, &pods, "pods", "--all-namespaces"); err != nil {
		r.warn(sandboxCapacityCheck, err.Error())
		return
	}
	needs, err := readSandboxNeeds(ctx, k, values)
	if err != nil {
		r.warn(sandboxCapacityCheck, err.Error())
		return
	}
	result, err := sandboxFitResult(nodes, pods, needs)
	if err != nil {
		r.warn(sandboxCapacityCheck, err.Error())
		return
	}
	r.add(result)
}
