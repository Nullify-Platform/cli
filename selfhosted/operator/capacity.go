package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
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

// parseCPU parses a CPU quantity such as 200m, 2 or 0.5 into millicores.
func parseCPU(quantity string) (int64, error) {
	if milli, ok := strings.CutSuffix(quantity, "m"); ok {
		value, err := strconv.ParseInt(milli, 10, 64)
		return value, err
	}
	value, err := strconv.ParseFloat(quantity, 64)
	return int64(math.Round(value * 1000)), err
}

var memorySuffixes = []struct {
	suffix string
	factor float64
}{
	{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40},
	{"k", 1e3}, {"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12},
}

// parseMemory parses a memory quantity such as 512Mi, 4G or 1048576 into bytes.
func parseMemory(quantity string) (int64, error) {
	for _, unit := range memorySuffixes {
		if number, ok := strings.CutSuffix(quantity, unit.suffix); ok {
			value, err := strconv.ParseFloat(number, 64)
			return int64(value * unit.factor), err
		}
	}
	value, err := strconv.ParseFloat(quantity, 64)
	return int64(value), err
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

// workload is a Deployment or StatefulSet of a rendered manifest.
type workload struct {
	name   string
	perPod resources
	pod    podSpec
}

// workloadDemand is the requests of the Deployments and StatefulSets of a
// rendered manifest.
type workloadDemand struct {
	total     resources
	workloads []workload
}

// manifestDemand sums the Pod requests of the Deployments and StatefulSets of
// a rendered manifest, times their replicas. DaemonSets, CronJobs and task
// Jobs are not counted.
func manifestDemand(manifest string) (workloadDemand, error) {
	var demand workloadDemand
	decoder := yaml.NewDecoder(strings.NewReader(manifest))
	for {
		var object struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Replicas *int64 `yaml:"replicas"`
				Template struct {
					Spec podSpec `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return demand, nil
		} else if err != nil {
			return workloadDemand{}, fmt.Errorf("decode rendered manifest: %w", err)
		}
		if object.Kind != "Deployment" && object.Kind != "StatefulSet" {
			continue
		}
		perPod, err := object.Spec.Template.Spec.effectiveRequests()
		if err != nil {
			return workloadDemand{}, fmt.Errorf("%s %s: %w", object.Kind, object.Metadata.Name, err)
		}
		replicas := int64(1)
		if object.Spec.Replicas != nil {
			replicas = *object.Spec.Replicas
		}
		demand.total = demand.total.plus(perPod.times(replicas))
		demand.workloads = append(demand.workloads, workload{name: object.Metadata.Name, perPod: perPod, pod: object.Spec.Template.Spec})
	}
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

	// unplaced is the first workload whose Pod fits no node that accepts it,
	// and nil when each Pod fits one.
	unplaced *workload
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

	placed := make([]bool, len(workloads))
	for _, n := range list.Items {
		if n.Spec.Unschedulable || !n.ready() {
			continue
		}
		allocatable, err := requestsOf(n.Status.Allocatable)
		if err != nil {
			return nodeCapacity{}, fmt.Errorf("node %s: %w", n.Metadata.Name, err)
		}
		accepted := false
		for i, w := range workloads {
			if !w.pod.accepts(n) {
				continue
			}
			accepted = true
			placed[i] = placed[i] || w.perPod.fitsIn(allocatable)
		}
		if !accepted {
			continue
		}
		capacity.nodes++
		capacity.usable[n.Metadata.Name] = true
		capacity.allocatable = capacity.allocatable.plus(allocatable)
	}

	if i := slices.Index(placed, false); i >= 0 {
		capacity.unplaced = &workloads[i]
	}
	return capacity, nil
}

type requestedPods struct {
	Items []struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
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
	var total resources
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
			return resources{}, err
		}
		total = total.plus(requests)
	}
	return total, nil
}

// autoscalerNote tells the operator when a capacity shortfall is expected.
const autoscalerNote = "a node autoscaler (cluster-autoscaler, Karpenter, GKE Autopilot, AKS node autoprovisioning) or EKS Fargate adds nodes for Pending Pods; without one they stay Pending"

// capacityResult judges whether the demand of the release fits the current
// nodes. A shortfall only warns: a node autoscaler or Fargate adds nodes for
// Pending Pods, and the CLI cannot tell reliably whether the cluster has one.
func capacityResult(demand workloadDemand, capacity nodeCapacity, others resources) checkResult {
	const check = "node capacity"
	free := capacity.allocatable.minus(others)
	switch {
	case capacity.nodes == 0:
		return checkResult{check: check, status: statusWarn,
			detail: "no Ready node accepts the Pods of the release now (every node is cordoned, not Ready, tainted or excluded by nodeSelector); " + autoscalerNote,
			fix:    "with no node autoscaler: kubectl get nodes; add nodes, or set the tolerations and nodeSelector in advanced.workloadDefaults (sizing.md)"}
	case capacity.unplaced != nil:
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("one Pod of %s requests %s, and no current node both accepts it (nodeSelector and tolerations) and has that much allocatable; %s", capacity.unplaced.name, capacity.unplaced.perPod, autoscalerNote),
			fix:    "with no node autoscaler: add a larger node, or lower advanced.<component>.resources.requests (sizing.md)"}
	case !demand.total.fitsIn(free):
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("the release requests %s; %d current nodes have %s free after the other Pods; %s", demand.total, capacity.nodes, free, autoscalerNote),
			fix:    "with no node autoscaler: add nodes, or lower the requests of the components or switch off features (sizing.md); task Jobs need more on top"}
	case demand.total.milliCPU*100 > free.milliCPU*85 || demand.total.memory*100 > free.memory*85:
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("the release requests %s of %s free on %d nodes, with no room left for task Jobs", demand.total, free, capacity.nodes),
			fix:    "add nodes before the first scans (sizing.md)"}
	}
	return checkResult{check: check, status: statusPass,
		detail: fmt.Sprintf("the release requests %s of %s free on %d nodes (task Jobs and DaemonSets not counted)", demand.total, free, capacity.nodes)}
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

// checkCapacity checks that no node is under pressure and compares the CPU
// and memory that the planned release requests with the current nodes. With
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
	others, err := othersRequested(pods, k.release, capacity.usable)
	if err != nil {
		r.warn("node capacity", err.Error())
		return
	}
	r.add(capacityResult(demand, capacity, others))
}
