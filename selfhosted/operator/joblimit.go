package operator

import (
	"context"
	"fmt"
	"slices"
)

// maxConcurrentPath is the limit of the Jobs that run at the same time in each
// pool.
const maxConcurrentPath = "advanced.jobs.maxConcurrent"

// jobPools is the number of pools that each get the limit: tasks, functions,
// and the calls of a running Job. A Job that waits for its children holds its
// node, so one Job of each pool must fit at the same time.
const jobPools = 3

// smallestSandbox is what the smallest sandbox Pod of the release requests.
var smallestSandbox = resources{milliCPU: 4000, memory: 8 << 30}

// jobResources are the resources of a task Job in the values.
type jobResources struct {
	Requests map[string]string `json:"requests"`
}

// limitJobs writes the values file that limits the concurrent Jobs to what the
// nodes of the Jobs have free after the Pods of the release, and returns its
// path. A Job with no room stays Pending while its deadline runs. It returns
// "" when the limit of the chart fits, the values files set one, a node
// autoscaler adds nodes, or the cluster does not show its nodes and Pods.
func (r *setupRun) limitJobs(ctx context.Context) (string, error) {
	files, err := readValuesFiles(r.s.values)
	if err != nil {
		return "", err
	}
	if _, given := valuesAt(files, maxConcurrentPath); given || r.values.manifest == "" {
		return "", nil
	}

	var nodes nodeList
	if err := r.k.getAny(ctx, &nodes, "nodes"); err != nil {
		return "", nil //nolint:nilerr // the capacity check reports the nodes
	}
	var pods requestedPods
	if err := r.k.getAny(ctx, &pods, "pods", "--all-namespaces"); err != nil {
		return "", nil //nolint:nilerr // the capacity check reports the Pods
	}
	if nodeAutoscaler(ctx, r.k, nodes) != "" {
		return "", nil
	}
	room, jobNodes, err := jobRoom(r.values, nodes, pods, r.k.release)
	if err != nil {
		return "", fmt.Errorf("count the Jobs that fit the nodes: %w", err)
	}
	limit := jobLimit(r.values, room)
	if jobNodes == 0 || limit >= r.values.Advanced.Jobs.MaxConcurrent {
		return "", nil
	}

	r.jobLimitReason = fmt.Sprintf(", because %d %s the Jobs and %s room for %d in all pools together, after the other Pods; raise it in a values file when you add nodes",
		jobNodes, plural(jobNodes, "node accepts", "nodes accept"), plural(jobNodes, "has", "have"), room)
	return r.extraValues("jobs.yaml", map[string]any{"advanced": map[string]any{"jobs": map[string]any{"maxConcurrent": limit}}})
}

// jobRoom returns how many task Jobs the nodes that accept them can run at the
// same time, and the number of these nodes. It places the Pods of the release
// first, and one sandbox Pod, on a node of its own when there is one.
func jobRoom(values *chartValues, nodes nodeList, pods requestedPods, release string) (int, int, error) {
	jobs := values.Advanced.Jobs
	request, err := jobRequest(values)
	if err != nil {
		return 0, 0, err
	}
	demand, err := manifestDemand(values.manifest)
	if err != nil {
		return 0, 0, err
	}
	job := podSpec{NodeSelector: jobs.NodeSelector, Tolerations: jobs.Tolerations}
	sandbox := podSpec{NodeSelector: jobs.Sandbox.NodeSelector, Tolerations: jobs.Sandbox.Tolerations}
	capacity, err := schedulableCapacity(nodes, append(slices.Clone(demand.workloads), workload{pod: job}, workload{pod: sandbox}))
	if err != nil {
		return 0, 0, err
	}
	others, daemons, err := othersByNode(pods, release, capacity.usable)
	if err != nil {
		return 0, 0, err
	}

	free := placeRelease(demand.workloads, capacity, others, daemons).free
	if i := sandboxNode(capacity.schedulable, free, job, sandbox); i >= 0 {
		free[i] = free[i].minus(smallestSandbox)
	}

	room, jobNodes := 0, 0
	for i, n := range capacity.schedulable {
		if !job.accepts(n.node) {
			continue
		}
		jobNodes++
		room += int(request.countIn(free[i]))
	}
	return room, jobNodes, nil
}

// jobLimit is the limit of each pool for the room of all pools together, at
// least 1. It does not go below the limit that a task class of the values has,
// because the chart refuses that.
func jobLimit(values *chartValues, room int) int {
	limit := max(room/jobPools, 1)
	for _, class := range values.Advanced.Jobs.TaskClasses {
		limit = max(limit, class.MaxConcurrent)
	}
	return limit
}

// sandboxNode returns the index of a node with room for a sandbox Pod, first
// one that runs no task Jobs, or -1.
func sandboxNode(nodes []schedulableNode, free []resources, job, sandbox podSpec) int {
	shared := -1
	for i, n := range nodes {
		if !sandbox.accepts(n.node) || !smallestSandbox.fitsIn(free[i]) {
			continue
		}
		if !job.accepts(n.node) {
			return i
		}
		if shared < 0 {
			shared = i
		}
	}
	return shared
}

// jobRequest is the largest request of a task Job of any task class.
func jobRequest(values *chartValues) (resources, error) {
	jobs := values.Advanced.Jobs
	base, err := requestsOf(jobs.Resources.Requests)
	if err != nil {
		return resources{}, fmt.Errorf("advanced.jobs.resources: %w", err)
	}
	largest := base
	for class, settings := range jobs.TaskClasses {
		request, err := requestsOf(settings.Resources.Requests)
		if err != nil {
			return resources{}, fmt.Errorf("advanced.jobs.taskClasses.%s.resources: %w", class, err)
		}
		largest = resources{max(largest.milliCPU, request.milliCPU), max(largest.memory, request.memory)}
	}
	return largest, nil
}

// countIn returns how many times a fits in free.
func (a resources) countIn(free resources) int64 {
	count := int64(1 << 20)
	if a.milliCPU > 0 {
		count = min(count, free.milliCPU/a.milliCPU)
	}
	if a.memory > 0 {
		count = min(count, free.memory/a.memory)
	}
	return max(count, 0)
}

// checkJobRoom warns when the Jobs that advanced.jobs.maxConcurrent allows in
// all pools together have no room on the nodes that accept them: the others
// stay Pending. Without a rendered manifest it reads the one of the installed
// release. It adds no row when a node autoscaler adds nodes, or when the
// cluster does not show what it needs.
func checkJobRoom(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "task job capacity"
	limit := values.Advanced.Jobs.MaxConcurrent
	if limit == 0 {
		return
	}
	planned := *values
	if planned.manifest == "" {
		manifest, err := k.helm(ctx, "get", "manifest", k.release)
		if err != nil {
			return
		}
		planned.manifest = string(manifest)
	}

	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		return
	}
	var pods requestedPods
	if err := k.getAny(ctx, &pods, "pods", "--all-namespaces"); err != nil {
		return
	}
	if nodeAutoscaler(ctx, k, nodes) != "" {
		return
	}
	room, jobNodes, err := jobRoom(&planned, nodes, pods, k.release)
	if err != nil {
		r.warn(check, err.Error())
		return
	}

	all := jobPools * limit
	detail := fmt.Sprintf("%s: %d allows %d Jobs in its %d pools together, and the %d %s them %s room for %d after the other Pods",
		maxConcurrentPath, limit, all, jobPools, jobNodes, plural(jobNodes, "node that accepts", "nodes that accept"), plural(jobNodes, "has", "have"), room)
	switch {
	case jobNodes == 0:
		r.add(checkResult{check: check, status: statusWarn, detail: "no Ready node accepts the task Jobs, so no scan runs",
			fix: "add a node, or correct advanced.jobs.nodeSelector and advanced.jobs.tolerations"})
	case all > room:
		r.add(checkResult{check: check, status: statusWarn, detail: detail + ": the others wait for a node and can run out of time",
			fix: fmt.Sprintf("set %s: %d in a values file, or add nodes that accept the Jobs", maxConcurrentPath, jobLimit(values, room))})
	default:
		r.pass(check, detail)
	}
}
