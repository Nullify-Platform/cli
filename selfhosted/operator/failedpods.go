package operator

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// failedPodsLimit is how many Pods a failed wait keeps. The replicas of a
	// workload mostly fail for one reason.
	failedPodsLimit = 3
	// failedPodLogLines is how many log lines of each Pod it keeps.
	failedPodLogLines = 10
	// failedPodsTimeout bounds the reads of a failed wait.
	failedPodsTimeout = 30 * time.Second
	// maxPodReason is the most characters of the reasons of a Pod in an error.
	maxPodReason = 300
)

// failedPodsError is a wait for workloads that failed, with the Pods that were
// not ready then. A rollback removes these Pods, so nobody can read them
// later. The text has no log line: it goes into the error reports of the
// release, and a log can hold data of the customer.
type failedPodsError struct {
	err  error
	pods []PodProblem
}

func (e *failedPodsError) Error() string {
	text := e.err.Error()
	if errors.Is(e.err, ErrPodBlocked) {
		return text
	}
	for _, p := range e.pods {
		text += fmt.Sprintf(". Pod %s: %s", p.Pod, truncate(cell(strings.Join(p.Reasons, "; ")), maxPodReason))
	}
	return text
}

func (e *failedPodsError) Unwrap() error { return e.err }

// withFailedPods adds the Pods of the workloads that are not ready to err, the
// ones that err names first, and prints each one with the end of its log.
func withFailedPods(ctx context.Context, k *kube, workloads []waitTarget, err error) error {
	if ctx.Err() != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, failedPodsTimeout)
	defer cancel()

	pods, readErr := releasePods(ctx, k)
	if readErr != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: could not read why the Pods are not ready: %v\n", readErr)
		return err
	}
	pods.Items = slices.DeleteFunc(pods.Items, func(p pod) bool {
		return p.Metadata.DeletionTimestamp != nil || p.ofJob() || p.Status.Phase == "Succeeded" || podReady(p) ||
			!slices.ContainsFunc(workloads, func(w waitTarget) bool { return podOf(p, w) })
	})
	named := func(p pod) int { return strings.Index(err.Error(), "Pod "+p.Metadata.Name+":") }
	slices.SortStableFunc(pods.Items, func(a, b pod) int { return named(b) - named(a) })
	pods.Items = pods.Items[:min(len(pods.Items), failedPodsLimit)]
	if len(pods.Items) == 0 {
		return err
	}

	failed := &failedPodsError{err: err, pods: podProblems(ctx, k, pods, failedPodLogLines)}
	for _, p := range failed.pods {
		printPodProblem(k.stderr, p)
	}
	return failed
}

// podOf reports whether the name of the Pod is one that Kubernetes makes for
// the workload: <workload>-<hash>-<id> or <workload>-<id>.
func podOf(p pod, w waitTarget) bool {
	id, ok := strings.CutPrefix(p.Metadata.Name, w.name()+"-")
	return ok && strings.Count(id, "-") <= 1
}
