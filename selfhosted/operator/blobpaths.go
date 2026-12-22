package operator

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	// ErrObjectStorePath is returned for a Pod that cannot download a signed
	// object store URL.
	ErrObjectStorePath = errors.New("the download failed")

	urlQuery = regexp.MustCompile(`\?[^\s"']*`)
)

const (
	// blobPathsCheck fails when a Pod of the release cannot read a signed
	// object store URL. The scans, the dependency inventory and the fix
	// suggestions read and write such URLs.
	blobPathsCheck = "object store paths"

	blobPathsFix = "on EKS with the object store of the release, apply the current revision of the infra/eks module, which opens TCP 9000 from the sandboxes to it; " +
		"on another network, let the Pods of the job classes reach the object store (advanced.networkPolicy and the firewall of the cluster)"

	blobPathProbeDone = "blob-path-ok"

	// probeURLUnknown is the message of a k8s-preflight without -probe-url.
	probeURLUnknown = "flag provided but not defined: -probe-url"

	// blobPathProbeScript downloads the signed URL. It tries again, because a
	// network plugin can drop the traffic of a new Pod until it has the policies
	// of the Pod. It prints the last failure without the signature of the URL.
	// It tests the network path only: the workloads check the certificate.
	blobPathProbeScript = `for wait in 5 10 0; do
  if out=$(wget -q -T 15 --no-check-certificate -O - "$BLOB_URL" 2>&1); then echo ` + blobPathProbeDone + `; exit; fi
  sleep $wait
done
echo "$out" | sed 's/?[^ ]*//g'`
)

// checkObjectStorePaths downloads one signed object store URL from a workload
// Pod, a task Job Pod and a sandbox Pod, because each has its own egress rules.
// The URL names the endpoint that the release gives to these Pods.
func checkObjectStorePaths(ctx context.Context, k *kube, values *chartValues, r *report) {
	notTested := func(pod string, err error) {
		r.add(checkResult{check: blobPathsCheck, status: statusWarn, detail: pod + " is not tested: " + withoutQuery(err.Error()),
			fix: "correct the cause and run nullify selfhosted doctor --in-cluster again"})
	}
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		notTested("a workload Pod", err)
		return
	}
	defer box.stop(ctx)

	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-probe-url")
	switch {
	case err != nil && strings.Contains(err.Error(), probeURLUnknown):
		r.add(checkResult{check: blobPathsCheck, status: statusWarn, detail: "not checked with this release: its k8s-preflight makes no signed URL",
			fix: "upgrade the release, then run nullify selfhosted doctor --in-cluster again"})
		return
	case err != nil && !strings.Contains(err.Error(), remoteExit):
		notTested("a workload Pod", err)
		return
	}
	r.add(blobPathResult("a workload Pod", err))
	if err != nil {
		return
	}

	scheduling, err := readSandboxScheduling(ctx, k)
	if err != nil {
		notTested("a task Job Pod or a sandbox Pod", err)
		return
	}
	jobs := k.in(values.jobsNamespace(k.namespace))
	for _, pod := range []struct {
		class      string
		label      string
		scheduling sandboxScheduling
	}{
		{class: "task", label: "a task Job Pod"},
		{class: sandboxProbeClass, label: "a sandbox Pod", scheduling: scheduling},
	} {
		manifest, err := networkProbePod(k.release, box.template, pod.scheduling, networkProbe{
			name: "blob-path-probe-" + pod.class, class: pod.class, script: blobPathProbeScript,
			env: map[string]string{"BLOB_URL": strings.TrimSpace(string(out))},
		})
		if err != nil {
			notTested(pod.label, err)
			continue
		}
		output, err := runNetworkProbe(ctx, jobs, manifest)
		if err != nil {
			notTested(pod.label, err)
			continue
		}
		r.add(blobPathResult(pod.label, blobPathError(output)))
	}
}

// blobPathError returns nil when output is the log of a probe that downloaded
// the URL.
func blobPathError(output string) error {
	if strings.TrimSpace(output) == blobPathProbeDone {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrObjectStorePath, cell(output))
}

func blobPathResult(pod string, err error) checkResult {
	if err != nil {
		return checkResult{check: blobPathsCheck, status: statusFail, fix: blobPathsFix,
			detail: pod + " cannot download a signed object store URL: " + withoutQuery(err.Error())}
	}
	return checkResult{check: blobPathsCheck, status: statusPass, detail: pod + " downloads a signed object store URL"}
}

// withoutQuery removes the query of each URL in text, because the query of a
// signed URL is a credential.
func withoutQuery(text string) string {
	return urlQuery.ReplaceAllString(text, "")
}
