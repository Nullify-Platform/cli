package operator

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// hookLogInterval is the time between two reads of hookLogs. A Job that
// reaches its backoff limit deletes its Pod, and the log with it. Tests make it
// shorter.
var hookLogInterval = 5 * time.Second

// hookLogLines is the number of lines that hookLogs keeps of each log.
const hookLogLines = 40

// hookComponents are the components of the Jobs that helm runs before the
// workloads.
var hookComponents = []string{"preflight", "postgres-bootstrap", "stop-workloads", "migrate", "temporal-schema", "temporal-namespace"}

// hookLogs keeps the end of the logs of the containers that failed in
// the Jobs of hookComponents while helm runs.
type hookLogs struct {
	k *kube
	// earlier has the last failed run of each container from before helm started.
	earlier map[string]int
	failed  map[string]hookFailure
	// err is why the last list of the Pods could not be read.
	err  error
	stop func()
}

// hookFailure is the last failure of one container of a Job. run counts the runs
// of the container in its Pod: the restart count goes up when the next run starts.
type hookFailure struct {
	pod, name string
	exitCode  int
	run       int
	// previous reports that the container runs again or waits for that.
	previous bool
	seen     time.Time
	log      string
}

// followHookLogs starts to read the logs. The caller starts helm after it, and
// calls stop when helm ended, before print.
func followHookLogs(ctx context.Context, k *kube) *hookLogs {
	h := &hookLogs{k: k, earlier: map[string]int{}, failed: map[string]hookFailure{}}
	for _, failure := range hookFailures(h.pods(ctx)) {
		h.earlier[failure.key()] = failure.run
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(hookLogInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.read(ctx)
			}
		}
	}()
	h.stop = func() {
		cancel()
		<-done
	}
	return h
}

// pods lists the Pods of the Jobs. A list that cannot be read is empty, and is
// read again at the next interval, not at once.
func (h *hookLogs) pods(ctx context.Context) podList {
	var pods podList
	err := h.k.getJSON(context.WithValue(ctx, reconnectKey{}, nil), &pods, "pods", "--selector", releaseSelector(h.k.release)+",app.kubernetes.io/component in ("+strings.Join(hookComponents, ",")+")")
	if ctx.Err() == nil {
		h.err = err
	}
	if err != nil {
		return podList{}
	}
	return pods
}

// hookFailures returns the containers of pods whose last run failed.
func hookFailures(pods podList) []hookFailure {
	var failures []hookFailure
	for _, p := range pods.Items {
		for _, status := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
			last := status.failure()
			if last == nil {
				continue
			}
			failure := hookFailure{pod: p.Metadata.Name, name: status.Name, exitCode: last.ExitCode, run: status.RestartCount, previous: status.State.Terminated == nil, seen: time.Now()}
			if status.State.Running != nil {
				failure.run--
			}
			failures = append(failures, failure)
		}
	}
	return failures
}

func (f hookFailure) key() string { return f.pod + "/" + f.name }

// read adds the containers that failed since the last read.
func (h *hookLogs) read(ctx context.Context) {
	for _, failure := range hookFailures(h.pods(ctx)) {
		known, ok := h.failed[failure.key()]
		earlier, before := h.earlier[failure.key()]
		if ok && known.run >= failure.run || before && earlier >= failure.run {
			continue
		}

		args := []string{"logs", failure.pod, "-c", failure.name, fmt.Sprintf("--tail=%d", hookLogLines), "--limit-bytes=65536"}
		if failure.previous {
			args = append(args, "--previous")
		}
		out, err := h.k.kubectlIn(context.WithValue(ctx, reconnectKey{}, nil), args...)
		if err != nil && ok {
			continue
		}
		failure.log = string(out)
		if err != nil {
			failure.run--
			failure.log = "the log cannot be read: " + err.Error()
		}
		h.failed[failure.key()] = failure
	}
}

// print writes the end of the log of each container that failed, the last
// failure last, without the credentials that a support bundle masks too. When
// it knows no failure, it prints the logs of the Pods that exist.
func (h *hookLogs) print(ctx context.Context) {
	if ctx.Err() == nil {
		h.read(ctx)
	}
	if len(h.failed) == 0 {
		printHookLogs(ctx, h.k)
	}
	failures := make([]hookFailure, 0, len(h.failed))
	for _, failure := range h.failed {
		failures = append(failures, failure)
	}
	slices.SortFunc(failures, func(a, b hookFailure) int {
		return cmp.Or(a.seen.Compare(b.seen), strings.Compare(a.pod+a.name, b.pod+b.name))
	})
	if h.err != nil {
		_, _ = fmt.Fprintf(h.k.stderr, "nullify selfhosted: the Pods of the preflight and migration Jobs cannot be read, so a failure can be missing here: %v\n", h.err)
	}
	for _, failure := range failures {
		_, _ = fmt.Fprintf(h.k.stderr, "nullify selfhosted: container %s of Pod %s failed with exit code %d. The end of its log:\n%s\n",
			failure.name, failure.pod, failure.exitCode, strings.TrimSpace(string(redactBundleOutput([]byte(failure.log)))))
	}
}
