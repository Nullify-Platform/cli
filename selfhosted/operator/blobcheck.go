package operator

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"time"
)

// envBlobPresignEndpoint is the variable of the release that sets the host of
// presigned object store URLs.
const envBlobPresignEndpoint = "NULLIFY_BLOB_PRESIGN_ENDPOINT"

var forwardLine = regexp.MustCompile(`Forwarding from 127\.0\.0\.1:(\d+)`)

// blobCheck is the name of the object store compatibility check.
const blobCheck = "object store compatibility"

// checkBlobStore checks that the object store supports what the platform
// needs: conditional writes (If-None-Match and If-Match, which the work leases
// and outboxes rely on) and presigned GET and PUT URLs. Without a BlobProber,
// the object store checks of k8s-preflight run in a toolbox Pod of the
// release. With one, the probe runs from this machine, and reaches an
// in-cluster MinIO through a port-forward.
func checkBlobStore(ctx context.Context, k *kube, values *chartValues, r *report) {
	if k.opts.Blob == nil {
		checkBlobStoreInCluster(ctx, k, values, r)
		return
	}
	const check = blobCheck
	if values.blobWorkloadIdentity() {
		r.skip(check, "objectStore.external.auth=workloadIdentity: only the role of a Nullify ServiceAccount reaches the buckets; the preflight hook checks each one from the cluster")
		return
	}
	endpoint := values.facts.Blob.Endpoint
	var httpClient *http.Client
	if values.objectStoreInternal() {
		minio := name(k.release, "minio")
		forwarded, stop, err := portForward(ctx, k, "svc/"+minio, "9000")
		if err != nil {
			r.fail(check, err.Error())
			return
		}
		defer stop()
		endpoint = "http://" + forwarded
		if values.facts.Blob.TLSSecret != "" {
			endpoint = "https://" + forwarded
			httpClient, err = minioProbeClient(ctx, k, values.facts.Blob.TLSSecret, minio)
			if err != nil {
				r.fail(check, err.Error())
				return
			}
			defer httpClient.CloseIdleConnections()
		}
	}

	var secret struct {
		Data map[string]string `json:"data"`
	}
	if err := k.getJSON(ctx, &secret, "secret", values.facts.Blob.Secret); err != nil {
		r.fail(check, "read the object store Secret: "+err.Error())
		return
	}
	id, idErr := base64.StdEncoding.DecodeString(secret.Data["access-key-id"])
	key, keyErr := base64.StdEncoding.DecodeString(secret.Data["secret-access-key"])
	if err := errors.Join(idErr, keyErr); err != nil || len(id) == 0 || len(key) == 0 {
		r.fail(check, "Secret "+values.facts.Blob.Secret+" has no access-key-id and secret-access-key")
		return
	}
	buckets := values.facts.Blob.Buckets
	bucket := buckets[firstNonEmpty(sortedKeys(buckets)...)]
	if admin, ok := buckets["BUCKET_NAME"]; ok {
		bucket = admin
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		r.fail(check, err.Error())
		return
	}
	object := "nullify-doctor/" + hex.EncodeToString(suffix)
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	target := BlobTarget{
		Endpoint:        endpoint,
		Region:          values.facts.Blob.Region,
		PathStyle:       values.facts.Blob.PathStyle,
		AccessKeyID:     string(id),
		SecretAccessKey: string(key),
		Bucket:          bucket,
		Object:          object,
		HTTPClient:      httpClient,
	}
	if err := k.opts.Blob.Probe(ctx, target); err != nil {
		r.fail(check, fmt.Sprintf("bucket %s at %s: %v", bucket, values.facts.Blob.Endpoint, err))
		return
	}
	r.pass(check, fmt.Sprintf("bucket %s: conditional writes and presigned URLs work", bucket))
}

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

// checkBlobStoreInCluster runs the object store checks of k8s-preflight in a
// toolbox Pod with the configuration and the identity of the api.
func checkBlobStoreInCluster(ctx context.Context, k *kube, values *chartValues, r *report) {
	box, err := startToolboxMode(ctx, k, values, toolboxWorkload)
	if err != nil {
		r.add(checkResult{check: blobCheck, status: statusFail, detail: err.Error(), fix: "nullify selfhosted status; the toolbox Pod runs the schema-runner image of the api Deployment"})
		return
	}
	defer box.stop(ctx)

	out, err := box.output(ctx, "/usr/local/bin/k8s-preflight", "-phase", "health", "-format", "json", "-checks", "objectstore")
	for _, result := range preflightResults(out, err) {
		r.add(result)
	}
}

func minioProbeClient(ctx context.Context, k *kube, secret, serverName string) (*http.Client, error) {
	encodedCA, err := k.kubectlIn(ctx, "get", "secret", secret, "-o", `jsonpath={.data.ca\.crt}`)
	if err != nil {
		return nil, fmt.Errorf("read the MinIO CA from Secret %s: %w", secret, err)
	}
	cert, err := base64.StdEncoding.DecodeString(string(encodedCA))
	if err != nil {
		return nil, fmt.Errorf("decode ca.crt of Secret %s: %w", secret, err)
	}
	return blobTLSClient(cert, serverName)
}

func blobTLSClient(ca []byte, serverName string) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%w: invalid MinIO ca.crt", ErrCommand)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: transport}, nil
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
