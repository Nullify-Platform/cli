package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// stuckPodTries is how often replaceStuckPods tries again when the cluster cannot
// be read, or when a Pod changes between the read and the delete.
const stuckPodTries = 3

// stuckPodLimit is how long replaceStuckPods waits at most, so that the wait for
// the workloads after it still finds a Pod that cannot start early.
const stuckPodLimit = 2 * time.Minute

const (
	revisionLabel       = "controller-revision-hash"
	postgresqlComponent = "postgresql"
)

// statefulSet is a StatefulSet as replaceStuckPods reads it.
type statefulSet struct {
	Metadata struct {
		Name        string            `json:"name"`
		UID         string            `json:"uid"`
		Generation  int64             `json:"generation"`
		Labels      map[string]string `json:"labels"`
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		PodManagementPolicy string `json:"podManagementPolicy"`
		UpdateStrategy      struct {
			Type          string `json:"type"`
			RollingUpdate struct {
				Partition int `json:"partition"`
			} `json:"rollingUpdate"`
		} `json:"updateStrategy"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64  `json:"observedGeneration"`
		UpdateRevision     string `json:"updateRevision"`
	} `json:"status"`
}

// waitsForOldPods reports a StatefulSet that does not replace a Pod that is not
// ready when its template changes. Kubernetes refuses a change of the policy.
func (s statefulSet) waitsForOldPods() bool {
	return s.Spec.PodManagementPolicy != "Parallel" && s.Spec.UpdateStrategy.Type != "OnDelete"
}

// notReady returns the Pods of the StatefulSet that are not ready and that
// nothing deletes yet.
func (s statefulSet) notReady(pods podList) []pod {
	var found []pod
	for _, p := range pods.Items {
		owned := slices.ContainsFunc(p.Metadata.OwnerReferences, func(o podOwner) bool {
			return o.Kind == "StatefulSet" && o.Controller && o.UID != "" && o.UID == s.Metadata.UID
		})
		if owned && p.Metadata.DeletionTimestamp == nil && p.readyCondition().Status != "True" {
			found = append(found, p)
		}
	}
	return found
}

// keepsPod returns why the CLI does not delete a Pod of the StatefulSet that is
// not ready, or "".
func (s statefulSet) keepsPod(k *kube, p pod) string {
	switch {
	case !k.marks(s.Metadata.Labels, s.Metadata.Annotations):
		return notOfRelease
	case s.Spec.UpdateStrategy.RollingUpdate.Partition != 0:
		return "the StatefulSet holds back its updates with a partition"
	case p.Metadata.Labels[revisionLabel] == "" || p.Metadata.UID == "" || p.Metadata.ResourceVersion == "":
		return "its revision cannot be told"
	case !p.neverReady():
		return "it was ready before, or that cannot be told"
	case (s.Metadata.Labels["app.kubernetes.io/component"] == postgresqlComponent || strings.HasSuffix(s.Metadata.Name, "-postgresql")) && p.ranContainer():
		return "a container of PostgreSQL has started in it"
	}
	return ""
}

func (p pod) readyCondition() podCondition {
	i := slices.IndexFunc(p.Status.Conditions, func(c podCondition) bool { return c.Type == "Ready" })
	if i < 0 {
		return podCondition{}
	}
	return p.Status.Conditions[i]
}

// neverReady reports a Pod whose status shows that it was not ready at any time. The
// kubelet writes the Ready condition and then the start time in its first
// report, and changes the time of the condition only with its status. So a Pod
// whose condition changed after the start time can have been ready.
func (p pod) neverReady() bool {
	ready := p.readyCondition()
	if ready.Type == "" {
		return p.Status.Phase == "Pending" && !p.ranContainer()
	}
	return ready.Status == "False" && !ready.LastTransitionTime.IsZero() && p.Status.StartTime != nil &&
		!ready.LastTransitionTime.After(*p.Status.StartTime)
}

// ranContainer reports a Pod in which a container, also an init container, has
// started.
func (p pod) ranContainer() bool {
	return slices.ContainsFunc(slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses), func(c containerStatus) bool {
		return c.State.Running != nil || c.State.Terminated != nil || c.LastState.Terminated != nil || c.RestartCount > 0
	})
}

// readStatefulSets returns the StatefulSets of the release that wait for old
// Pods, and the Pods of the release. It reads no Pods when there are none.
func readStatefulSets(ctx context.Context, k *kube) ([]statefulSet, podList, error) {
	var sets struct {
		Items []statefulSet `json:"items"`
	}
	var pods podList
	if err := k.getJSON(ctx, &sets, "statefulset", "--selector", releaseSelector(k.release)); err != nil {
		return nil, pods, fmt.Errorf("read the StatefulSets of release %s: %w", k.release, err)
	}
	waiting := slices.DeleteFunc(sets.Items, func(s statefulSet) bool { return !s.waitsForOldPods() })
	if len(waiting) == 0 {
		return nil, pods, nil
	}
	if err := k.getJSON(ctx, &pods, "pods", "--selector", releaseSelector(k.release)); err != nil {
		return nil, pods, fmt.Errorf("read the Pods of release %s: %w", k.release, err)
	}
	return waiting, pods, nil
}

// replaceStuckPods deletes the Pods of the release that keep the settings from
// before a change for ever: Kubernetes replaces a StatefulSet Pod of an old
// revision only after it is ready. It deletes only a Pod that was never ready,
// and prints the command for every other one. The volume claims stay. It waits
// until deadline, at most stuckPodLimit, for Kubernetes to see the change. A
// cluster that cannot be read does not stop the operation: the wait for the
// workloads that follows judges it.
func replaceStuckPods(ctx context.Context, k *kube, deadline time.Time) {
	settled := map[string]bool{}
	conflicts := map[string]int{}
	failures := 0
	if limit := time.Now().Add(stuckPodLimit); limit.Before(deadline) {
		deadline = limit
	}
	for {
		last := !time.Now().Add(pollInterval).Before(deadline)
		sets, pods, err := readStatefulSets(ctx, k)
		if err != nil {
			failures++
			if failures < stuckPodTries && !last && sleep(ctx, pollInterval) == nil {
				continue
			}
			if ctx.Err() == nil {
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: cannot tell whether a Pod keeps the settings from before this change: %v. If a Pod of a StatefulSet does not become ready, run %s\n", err, k.kubectlHint("delete pod <name>"))
			}
			return
		}
		failures = 0

		again := false
		for _, s := range sets {
			seen := s.Status.ObservedGeneration >= s.Metadata.Generation && s.Status.UpdateRevision != ""
			if !seen && !last {
				again = true
				continue
			}
			for _, p := range s.notReady(pods) {
				if seen && p.Metadata.Labels[revisionLabel] == s.Status.UpdateRevision || settled[p.Metadata.UID] {
					continue
				}
				reason := s.keepsPod(k, p)
				if !seen {
					reason = "Kubernetes did not report the change of the StatefulSet in time"
				}
				if reason == "" {
					err := deletePod(ctx, k, p)
					switch {
					case err == nil:
						_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: deleted Pod %s of StatefulSet %s: it was never ready, and Kubernetes does not give the new settings to such a Pod. The StatefulSet makes it again with them, and its volume claims stay\n", p.Metadata.Name, s.Metadata.Name)
					case strings.Contains(err.Error(), "(NotFound)"):
					case strings.Contains(err.Error(), "(Conflict)") && conflicts[p.Metadata.UID] < stuckPodTries && !last:
						conflicts[p.Metadata.UID]++
						again = true
						continue
					default:
						reason = err.Error()
					}
				}
				settled[p.Metadata.UID] = true
				if reason != "" {
					_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Pod %s of StatefulSet %s is not ready and can keep the settings from before this change. The CLI does not delete it: %s. If it does not become ready, run %s: the StatefulSet makes it again with the new settings, and its volume claims stay\n",
						p.Metadata.Name, s.Metadata.Name, reason, k.kubectlHint("delete pod "+p.Metadata.Name))
				}
			}
		}
		if !again || last || sleep(ctx, pollInterval) != nil {
			return
		}
	}
}

// deletePod deletes the Pod only when it did not change since it was read.
func deletePod(ctx context.Context, k *kube, p pod) error {
	options, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "DeleteOptions",
		"preconditions": map[string]string{"uid": p.Metadata.UID, "resourceVersion": p.Metadata.ResourceVersion},
	})
	if err != nil {
		return fmt.Errorf("encode the delete of Pod %s: %w", p.Metadata.Name, err)
	}
	path := "/api/v1/namespaces/" + k.namespace + "/pods/" + p.Metadata.Name
	if _, err := capture(ctx, bytes.NewReader(options), "kubectl delete", "kubectl", k.kubectlArgs([]string{"delete", "--raw", path, "--filename", "-"})...); err != nil {
		return fmt.Errorf("delete Pod %s: %w", p.Metadata.Name, err)
	}
	return nil
}

// previewStuckPods names the Pods that replaceStuckPods deletes when the change
// gives their StatefulSet new settings.
func previewStuckPods(ctx context.Context, k *kube, out io.Writer) {
	sets, pods, err := readStatefulSets(ctx, k)
	if err != nil {
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: warning: cannot tell which Pods the change would delete: %v\n", err)
		return
	}
	for _, s := range sets {
		for _, p := range s.notReady(pods) {
			if s.keepsPod(k, p) == "" {
				_, _ = fmt.Fprintf(out, "Pod %s was never ready. If the change gives StatefulSet %s new settings, the CLI deletes this Pod, so that it is made again with them. Its volume claims stay.\n", p.Metadata.Name, s.Metadata.Name)
			}
		}
	}
}
