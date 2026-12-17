package operator

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// oomRecent is how long after a memory kill a container that runs again
// still counts as a failure.
const oomRecent = 15 * time.Minute

// stuckPod is a container or Pod that waits for a reason that an operator
// fixes in the values or the cluster.
type stuckPod struct {
	pod     string
	what    string
	reason  string
	message string
	fix     string
	warning bool
}

// startupReasons are the waiting reasons of a container that does not start,
// with the way out. CrashLoopBackOff has its own check.
var startupReasons = map[string]string{
	"ErrImagePull":               imagePullFix,
	"ImagePullBackOff":           imagePullFix,
	"InvalidImageName":           imagePullFix,
	"ErrImageNeverPull":          imagePullFix,
	"CreateContainerConfigError": "a Secret or ConfigMap key that the Pod mounts is missing: nullify selfhosted doctor lists every Secret and ConfigMap the values name",
	"CreateContainerError":       "kubectl describe pod shows the runtime error; check the RuntimeClass and the security context",
	"RunContainerError":          "kubectl describe pod shows the runtime error; check the RuntimeClass and the security context",
}

const imagePullFix = "the node cannot pull the image: a private registry needs a docker-registry Secret in advanced.images.pullSecrets " +
	"(nullify selfhosted license pull-secret --apply makes one); a wrong path or tag needs advanced.images.registry, advanced.images.overrides or the image tag, and a mirror needs the digest (troubleshooting.md, Image pull errors)"

func imagePullAdvice(image, managedRegistry string) string {
	registry, _, _ := strings.Cut(image, "/")
	if managedRegistry != "" && registry == managedRegistry {
		return "check the managed pull Secret in the Pod's namespace and rerun nullify selfhosted license pull-secret --apply if it has expired; check that the image tag or digest exists"
	}
	if (strings.Contains(registry, ".dkr.ecr.") || strings.Contains(registry, ".dkr.ecr-fips.")) &&
		(strings.HasSuffix(registry, ".amazonaws.com") || strings.HasSuffix(registry, ".amazonaws.com.cn")) {
		return "check the node IAM role or Fargate pod execution role, the ECR repository grant, region and image digest; if using a Docker registry Secret, check its credentials"
	}
	return imagePullFix
}

// unschedulableFix names the way out of a Pod that no node accepts, by the
// words of the scheduler message.
func unschedulableFix(message string) string {
	switch {
	case strings.Contains(message, "Insufficient"):
		return "no node has the requested CPU or memory free: add nodes, or lower the requests of the components (sizing.md)"
	case strings.Contains(message, "PersistentVolumeClaim") || strings.Contains(message, "persistentvolumeclaim"):
		return "a PersistentVolumeClaim is not bound: kubectl get pvc,storageclass; set a default StorageClass or the storageClassName of the dependency"
	case strings.Contains(message, "taint") || strings.Contains(message, "node affinity") || strings.Contains(message, "node selector"):
		return "no node matches the nodeSelector or tolerates the taints: check advanced.workloadDefaults and the node labels and taints"
	}
	return "kubectl describe pod shows the scheduler events"
}

// findStuckPods lists the containers of the Pods that wait to start and the
// Pods that no node accepts.
func findStuckPods(pods podList, now time.Time, managedRegistry string) []stuckPod {
	var stuck []stuckPod
	for _, p := range pods.Items {
		if p.Status.Phase == "Succeeded" {
			continue
		}
		first := len(stuck)
		for _, condition := range p.Status.Conditions {
			if condition.Type == "PodScheduled" && condition.Status == "False" && condition.Reason == "Unschedulable" {
				stuck = append(stuck, stuckPod{pod: p.Metadata.Name, what: "Pod", reason: "Unschedulable", message: condition.Message, fix: unschedulableFix(condition.Message)})
			}
		}
		for _, group := range []struct {
			kind     string
			statuses []containerStatus
		}{{"init container", p.Status.InitContainerStatuses}, {"container", p.Status.ContainerStatuses}} {
			for _, status := range group.statuses {
				if status.State.Waiting != nil {
					if fix, ok := startupReasons[status.State.Waiting.Reason]; ok {
						if fix == imagePullFix {
							fix = imagePullAdvice(status.Image, managedRegistry)
						}
						stuck = append(stuck, stuckPod{pod: p.Metadata.Name, what: group.kind + " " + status.Name + " (image " + status.Image + ")",
							reason: status.State.Waiting.Reason, message: status.State.Waiting.Message, fix: fix})
					}
				}
				if terminated := status.LastState.Terminated; terminated != nil && terminated.Reason == "OOMKilled" {
					settled := status.Ready && now.Sub(terminated.FinishedAt) > oomRecent
					stuck = append(stuck, stuckPod{pod: p.Metadata.Name, what: group.kind + " " + status.Name, reason: "OOMKilled", warning: settled,
						fix: "raise advanced.<component>.resources.limits.memory, or lower the load (sizing.md)"})
				}
			}
		}
		for i := first; i < len(stuck); i++ {
			stuck[i].warning = stuck[i].warning || p.background()
		}
	}
	return stuck
}

// podStartupResult fails when a Pod of the release cannot start for a reason
// the values or the cluster decide: an image that cannot be pulled, a missing
// Secret key, a Pod no node accepts or a container that the kernel killed for
// memory. It only warns for a container that the kernel killed for memory
// over 15 minutes ago and that is ready now, and for a Pod of a background Job,
// such as the first vulnerability import. It names the Pod, the image and
// the Kubernetes message.
func podStartupResult(pods podList, now time.Time, managedRegistry string) checkResult {
	stuck := findStuckPods(pods, now, managedRegistry)
	if len(stuck) == 0 {
		return checkResult{check: "pod startup", status: statusPass, detail: "no Pod waits on an image, a Secret, the scheduler or a memory kill"}
	}
	var details, fixes []string
	status := statusWarn
	seen := map[string]bool{}
	for _, s := range stuck {
		if !s.warning {
			status = statusFail
		}
		detail := fmt.Sprintf("%s %s %s", s.pod, s.what, s.reason)
		if message := cell(s.message); message != "" {
			detail += ": " + truncate(message, 240)
		}
		details = append(details, detail)
		if !seen[s.fix] {
			seen[s.fix] = true
			fixes = append(fixes, s.fix)
		}
	}
	return checkResult{check: "pod startup", status: status, detail: strings.Join(details, "; "), fix: strings.Join(fixes, "; ")}
}

// truncate shortens text to at most limit bytes and adds "..." when it cuts.
// It does not split a UTF-8 character.
func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return strings.TrimSpace(text[:limit]) + "..."
}
