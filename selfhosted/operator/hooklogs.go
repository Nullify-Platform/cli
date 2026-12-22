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
var hookComponents = []string{"preflight", "postgres-bootstrap", "migrate", "temporal-schema", "temporal-namespace"}

// hookLogs keeps the end of the logs of the containers that failed in
// the Jobs of hookComponents while helm runs.
type hookLogs struct {
	k      *kube
	failed map[string]hookFailure
	// err is why the last list of the Pods could not be read.
	err  error
	stop func()
}

// hookFailure is the last failure of one container of a Job.
type hookFailure struct {
	pod, name string
	exitCode  int
	restarts  int
	seen      time.Time
	log       string
}

// followHookLogs starts to read the logs. The caller calls stop when helm
// ended, before print.
func followHookLogs(ctx context.Context, k *kube) *hookLogs {
	h := &hookLogs{k: k, failed: map[string]hookFailure{}}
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

// read adds the containers that failed since the last read. A list that cannot
// be read is read again at the next interval.
func (h *hookLogs) read(ctx context.Context) {
	var pods podList
	if h.err = h.k.getJSON(ctx, &pods, "pods", "--selector", releaseSelector(h.k.release)+",app.kubernetes.io/component in ("+strings.Join(hookComponents, ",")+")"); h.err != nil {
		return
	}
	for _, p := range pods.Items {
		for _, status := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses) {
			failure := hookFailure{pod: p.Metadata.Name, name: status.Name, restarts: status.RestartCount, seen: time.Now()}
			args := []string{"logs", failure.pod, "-c", failure.name, fmt.Sprintf("--tail=%d", hookLogLines), "--limit-bytes=65536"}
			switch now, last := status.State.Terminated, status.LastState.Terminated; {
			case now != nil && now.ExitCode != 0:
				failure.exitCode = now.ExitCode
			case now == nil && last != nil && last.ExitCode != 0:
				failure.exitCode = last.ExitCode
				failure.restarts--
				args = append(args, "--previous")
			default:
				continue
			}

			key := failure.pod + "/" + failure.name
			known, ok := h.failed[key]
			if ok && known.restarts >= failure.restarts {
				continue
			}
			out, err := h.k.kubectlIn(ctx, args...)
			if err != nil {
				if !ok {
					failure.restarts--
					failure.log = "the log cannot be read: " + err.Error()
					h.failed[key] = failure
				}
				continue
			}
			failure.log = string(out)
			h.failed[key] = failure
		}
	}
}

// print writes the end of the log of each container that failed, the last
// failure last, without the credentials that a support bundle masks too.
func (h *hookLogs) print(ctx context.Context) {
	h.read(ctx)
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
