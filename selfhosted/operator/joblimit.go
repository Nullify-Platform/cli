package operator

import (
	"context"
	"errors"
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

// chartJobLimit is the default of advanced.jobs.maxConcurrent in the chart. The
// values of a release do not show a default that a value replaced.
const chartJobLimit = 4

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
	needs, err := readSandboxNeeds(ctx, r.k, r.values)
	if err != nil {
		return "", nil //nolint:nilerr // the sandbox capacity check reports it
	}
	free, err := jobRoom(r.values, nodes, pods, r.k.release, needs)
	if err != nil {
		return "", fmt.Errorf("count the Jobs that fit the nodes: %w", err)
	}
	limit := jobLimit(r.values, free.jobs)
	if free.nodes == 0 || limit >= r.values.Advanced.Jobs.MaxConcurrent {
		return "", nil
	}

	r.jobLimitReason = fmt.Sprintf(", because %d %s the Jobs and %s room for %d in all pools together, after the other Pods; raise it in a values file when you add nodes",
		free.nodes, plural(free.nodes, "node accepts", "nodes accept"), plural(free.nodes, "has", "have"), free.jobs)
	return r.extraValues("jobs.yaml", map[string]any{"advanced": map[string]any{"jobs": map[string]any{"maxConcurrent": limit}}})
}

// freeJobs is the room of the nodes for task Jobs.
type freeJobs struct {
	// jobs is how many task Jobs run at the same time on nodes, the number of
	// nodes that accept them.
	jobs, nodes int
	// noSandbox is true when a sandbox that the release needs has no node.
	noSandbox bool
}

// jobRoom counts the task Jobs that the nodes that accept them can run at the
// same time. It places the Pods of the release first, and one sandbox Pod when
// the release starts sandboxes, on a node of its own when there is one.
func jobRoom(values *chartValues, nodes nodeList, pods requestedPods, release string, needs sandboxNeeds) (freeJobs, error) {
	jobs := values.Advanced.Jobs
	request, err := jobRequest(values)
	if err != nil {
		return freeJobs{}, err
	}
	demand, err := manifestDemand(values.manifest)
	if err != nil {
		return freeJobs{}, err
	}
	job := podSpec{NodeSelector: jobs.NodeSelector, Tolerations: jobs.Tolerations}
	capacity, err := schedulableCapacity(nodes, append(slices.Clone(demand.workloads), workload{pod: job}, workload{pod: needs.pod}))
	if err != nil {
		return freeJobs{}, err
	}
	others, daemons, err := othersByNode(pods, release, capacity.usable)
	if err != nil {
		return freeJobs{}, err
	}

	var room freeJobs
	free := placeRelease(demand.workloads, capacity, others, daemons).free
	if values.runsSandboxes() {
		size := needs.smallest.plus(needs.overhead.resources)
		if i := sandboxNode(capacity.schedulable, free, job, needs.pod, size); i >= 0 {
			free[i] = free[i].minus(size)
		} else {
			room.noSandbox = true
		}
	}
	for i, n := range capacity.schedulable {
		if !job.accepts(n.node) {
			continue
		}
		room.nodes++
		room.jobs += int(request.countIn(free[i]))
	}
	return room, nil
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

// sandboxNode returns the index of a node with room for a sandbox Pod of size,
// first one that runs no task Jobs, or -1.
func sandboxNode(nodes []schedulableNode, free []resources, job, sandbox podSpec, size resources) int {
	shared := -1
	for i, n := range nodes {
		if !sandbox.accepts(n.node) || !size.fitsIn(free[i]) {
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

const jobQuotaCheck = "task job quota"

// jobQuotaResult warns when the Jobs that advanced.jobs.maxConcurrent allows in
// all pools together, with one sandbox, need more than advanced.jobs.resourceQuota:
// Kubernetes then refuses the Pods of the others.
func jobQuotaResult(values *chartValues, needs sandboxNeeds) (checkResult, bool, error) {
	quota := values.Advanced.Jobs.ResourceQuota
	allowed, err := requestsOf(map[string]string{"cpu": string(quota["requests.cpu"]), "memory": string(quota["requests.memory"])})
	if err != nil {
		return checkResult{}, false, fmt.Errorf("advanced.jobs.resourceQuota: %w", err)
	}
	request, err := jobRequest(values)
	if err != nil {
		return checkResult{}, false, err
	}
	all := int64(jobPools * values.Advanced.Jobs.MaxConcurrent)
	needed := request.times(all)
	if values.runsSandboxes() {
		needed = needed.plus(needs.smallest.plus(needs.overhead.resources))
	}
	if (allowed.milliCPU == 0 || needed.milliCPU <= allowed.milliCPU) && (allowed.memory == 0 || needed.memory <= allowed.memory) {
		return checkResult{}, false, nil
	}
	return checkResult{check: jobQuotaCheck, status: statusWarn,
		detail: fmt.Sprintf("%s: %d allows %d Jobs in its %d pools together, which need %s with one sandbox, and advanced.jobs.resourceQuota admits %s: the others wait and can run out of time",
			maxConcurrentPath, values.Advanced.Jobs.MaxConcurrent, all, jobPools, needed, allowed),
		fix: "raise requests.cpu and requests.memory of advanced.jobs.resourceQuota, or lower " + maxConcurrentPath}, true, nil
}

// checkJobRoom warns when the Jobs that advanced.jobs.maxConcurrent allows in
// all pools together have no room on the nodes that accept them, because the
// others stay Pending, and when a small limit leaves most of the room unused.
// Without a rendered manifest it reads the one of the installed release. When a
// node autoscaler adds nodes, only the quota of the Job namespace counts. It adds
// no row when the cluster does not show what it needs.
func checkJobRoom(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "task job capacity"
	limit := values.Advanced.Jobs.MaxConcurrent
	if limit == 0 {
		return
	}
	needs, err := readSandboxNeeds(ctx, k, values)
	if err != nil {
		r.warn(check, err.Error())
		return
	}
	if result, exceeded, err := jobQuotaResult(values, needs); err != nil {
		r.warn(jobQuotaCheck, err.Error())
	} else if exceeded {
		r.add(result)
	}

	planned := *values
	if planned.manifest == "" {
		manifest, err := helmManifest(ctx, k)
		if errors.Is(err, errNoHelmRecord) {
			r.notChecked(check, errNoHelmRecord.Error(), "")
		}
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
	free, err := jobRoom(&planned, nodes, pods, k.release, needs)
	if err != nil {
		r.warn(check, err.Error())
		return
	}

	all := jobPools * limit
	fitting := min(jobLimit(values, free.jobs), chartJobLimit)
	detail := fmt.Sprintf("%s: %d allows %d Jobs in its %d pools together, and the %d %s them %s room for %d after the other Pods",
		maxConcurrentPath, limit, all, jobPools, free.nodes, plural(free.nodes, "node that accepts", "nodes that accept"), plural(free.nodes, "has", "have"), free.jobs)
	if free.noSandbox {
		detail += "; no node has room for a sandbox beside them"
	}
	switch {
	case free.nodes == 0:
		r.add(checkResult{check: check, status: statusWarn, detail: "no Ready node accepts the task Jobs, so no scan runs",
			fix: "add a node, or correct advanced.jobs.nodeSelector and advanced.jobs.tolerations"})
	case all > free.jobs:
		r.add(checkResult{check: check, status: statusWarn, detail: detail + ": the others wait for a node and can run out of time",
			fix: fmt.Sprintf("set %s: %d in a values file, or add nodes that accept the Jobs", maxConcurrentPath, jobLimit(values, free.jobs))})
	case fitting >= 2*limit:
		r.add(checkResult{check: check, status: statusWarn, detail: detail + ": scans wait while the nodes are idle",
			fix: fmt.Sprintf("nullify selfhosted config set %s=%d --apply", maxConcurrentPath, fitting)})
	default:
		r.pass(check, detail)
	}
}
