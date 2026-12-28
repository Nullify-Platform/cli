package operator

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// envBlobPresignEndpoint is the variable of the release that sets the host of
// presigned object store URLs.
const envBlobPresignEndpoint = "NULLIFY_BLOB_PRESIGN_ENDPOINT"

var forwardLine = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)

// blobCheck is the name of the object store compatibility check.
const blobCheck = "object store compatibility"

// toolboxBlobEnv makes the object store check of a toolbox Pod sign its URLs
// for the in-cluster address of an in-release object store. The public blob
// host is for browsers and the CLI: it can have no DNS record yet, and the
// NetworkPolicies keep the Pods from a private load balancer.
func toolboxBlobEnv(values *chartValues) []any {
	if !values.objectStoreInternal() || values.facts.Blob.Endpoint == "" {
		return nil
	}
	return []any{map[string]any{"name": envBlobPresignEndpoint, "value": values.facts.Blob.Endpoint}}
}

const (
	// blobFeatures checks that the object store supports what the platform
	// needs: conditional writes (If-None-Match and If-Match, which the work
	// leases and outboxes rely on) and presigned GET and PUT URLs.
	blobFeatures = "objectstore"
	// blobSample looks for the newest files that the database names, and warns
	// with the number that the object store does not have.
	blobSample = "objects"
)

// checkBlobStore runs groups of the object store checks of k8s-preflight in a
// toolbox Pod with the configuration and the identity of the api.
func checkBlobStore(ctx context.Context, k *kube, values *chartValues, r *report, groups ...string) {
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		r.add(checkResult{check: blobCheck, status: statusFail, detail: err.Error(), fix: "nullify selfhosted status; the toolbox Pod runs the schema-runner image of the api Deployment"})
		return
	}
	defer box.stop(ctx)

	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", "health", "-format", "json", "-checks", strings.Join(groups, ","))
	for _, result := range preflightResults(out, err) {
		r.add(result)
	}
}

// portForward forwards a random local port to a Service port of the release
// and returns the local address and a function that stops the forward.
func portForward(ctx context.Context, k *kube, service, port string) (string, func(), error) {
	forwardCtx, cancel := context.WithCancel(ctx)
	command := exec.CommandContext(forwardCtx, "kubectl", k.kubectlArgs([]string{"--namespace", k.namespace, "port-forward", service, ":" + port})...)
	stdout, err := command.StdoutPipe()
	if err != nil {
		cancel()
		return "", nil, fmt.Errorf("port-forward %s: %w", service, err)
	}
	if err := command.Start(); err != nil {
		cancel()
		return "", nil, fmt.Errorf("%w: port-forward %s: %w", ErrCommand, service, err)
	}
	stop := func() {
		cancel()
		_ = command.Wait()
	}
	found := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if match := forwardLine.FindStringSubmatch(scanner.Text()); match != nil {
				found <- match[1]
				_, _ = io.Copy(io.Discard, stdout)
				return
			}
		}
		close(found)
	}()
	select {
	case local, ok := <-found:
		if !ok {
			stop()
			return "", nil, fmt.Errorf("%w: port-forward %s ended before it forwarded", ErrCommand, service)
		}
		return "127.0.0.1:" + local, stop, nil
	case <-time.After(30 * time.Second):
		stop()
		return "", nil, fmt.Errorf("%w: port-forward %s did not start", ErrTimeout, service)
	}
}
