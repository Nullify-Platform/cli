package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// sandboxIsolationCheck fails when the sandboxes of the release do not
	// start, because the Pod reaches an address that the release tests before
	// each sandbox.
	sandboxIsolationCheck = "sandbox isolation"

	// sandboxExposureCheck fails when the Pod reaches another address that code
	// in a sandbox must not reach. The release starts its sandboxes all the same.
	sandboxExposureCheck = "sandbox exposure"

	// sandboxPortCheck fails when the Pod does not reach a ready resolver Pod
	// of the sandboxes over TCP, on the port that these Pods listen on.
	sandboxPortCheck = "sandbox TCP port 5353"

	// sandboxReleaseTarget is the target that the release also tests before it
	// starts a sandbox.
	sandboxReleaseTarget = "kubernetes-api-service"

	// sandboxProbeClass is the job class of the probe Pod. Every release
	// renders the policies of the sandbox class.
	sandboxProbeClass = "sandbox"

	// sandboxProbeNodes is the number of nodes whose addresses the probe
	// tries: the rules of a cluster do not differ from node to node.
	sandboxProbeNodes = 20

	sandboxProbeDone      = "probe-done"
	sandboxProbeNoNetwork = "no-network"
	sandboxResolverOpen   = "resolver-open "
	sandboxResolverClosed = "resolver-closed "

	// sandboxResolverPort is the TCP port of the resolver Service of the
	// sandboxes.
	sandboxResolverPort = "dns-tcp"

	sandboxIsolationFix = "on EKS give the sandbox Pods a security group of their own (advanced.jobs.sandbox.securityGroupIds, with ENABLE_POD_ENI set to \"true\" in the configuration of the vpc-cni add-on), because the VPC CNI does not apply " +
		"NetworkPolicy to the addresses of the nodes and the control plane; on other clusters use a network plugin that does (Calico or Cilium)"

	sandboxPortFix = "open TCP port 5353 from the sandbox Pods to the Pods and nodes of the cluster in the security group, the firewall and the cluster-wide network policies, " +
		"and check that the sandbox-dns Deployment runs; do this before you upgrade. On EKS the security group sandbox_pod_security_group of the infra/eks module has this port open; " +
		"a security group of your own needs an egress rule for TCP 5353 to the security groups of the cluster and the nodes, and these need the ingress rule from it"
)

// sandboxProbeLimit is how long the probe Pod may take to start and to end, for
// example while a node autoscaler adds a node.
const sandboxProbeLimit = 7 * time.Minute

// sandboxProbeScript prints "reached <name> <host>:<port>" for each target of
// TARGETS ("<name>=<host>:<port>", space separated) that it can connect to.
// CONTROL is the resolver of the sandboxes, which every sandbox may reach. The
// script proves with it, before and after, that the network of the Pod works.
// A network plugin can apply its rules some seconds after the Pod starts, so
// the script waits first, and reports a target only when a second connection
// opens too. It prints "resolver-open <host>:<port>" or "resolver-closed
// <host>:<port>" for each address of RESOLVERS, also when CONTROL does not
// answer.
const sandboxProbeScript = `reach() { nc -z -w 5 "${1%:*}" "${1##*:}" 2>/dev/null; }
resolvers() {
  for address in $RESOLVERS; do
    if reach "$address" || { sleep 5; reach "$address"; }; then echo "` + sandboxResolverOpen + `$address"; else echo "` + sandboxResolverClosed + `$address"; fi
  done
}
tries=0
until reach "$CONTROL"; do
  tries=$((tries + 1))
  if [ "$tries" -ge 12 ]; then resolvers; echo ` + sandboxProbeNoNetwork + `; exit 0; fi
  sleep 5
done
sleep 15
resolvers
for target in $TARGETS; do
  (
    address=${target#*=}
    reach "$address" || exit 0
    sleep 10
    if reach "$address"; then echo "reached ${target%%=*} $address"; fi
  ) &
done
wait
if reach "$CONTROL"; then echo ` + sandboxProbeDone + `; else echo ` + sandboxProbeNoNetwork + `; fi`

type sandboxProbeTarget struct {
	name string
	host string
	port int
}

func (t sandboxProbeTarget) String() string {
	return t.name + "=" + net.JoinHostPort(t.host, strconv.Itoa(t.port))
}

// sandboxScheduling is how the release starts sandbox guests: its runtime
// class, nodes and ServiceAccount, from the release ConfigMap.
type sandboxScheduling struct {
	runtimeClass   string
	nodeSelector   map[string]any
	tolerations    []any
	serviceAccount string
	// resolver is <namespace>/<name> of the DNS Service of the sandboxes.
	resolver string
}

type kubernetesEndpointSlices struct {
	Items []struct {
		AddressType string `json:"addressType"`
		Endpoints   []struct {
			Addresses  []string `json:"addresses"`
			Conditions struct {
				Ready *bool `json:"ready"`
			} `json:"conditions"`
		} `json:"endpoints"`
		Ports []struct {
			Name string `json:"name"`
			Port int    `json:"port"`
		} `json:"ports"`
	} `json:"items"`
}

type clusterNodes struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Status struct {
			Addresses []struct {
				Type    string `json:"type"`
				Address string `json:"address"`
			} `json:"addresses"`
		} `json:"status"`
	} `json:"items"`
}

// probeSandboxIsolation starts a Pod with the job class, runtime and nodes of
// a sandbox guest in the Job namespace, and adds the rows of
// sandboxIsolationResults. A probe that did not run to its end proves nothing,
// so its row is NOT CHECKED.
func probeSandboxIsolation(ctx context.Context, k *kube, values *chartValues, r *report) {
	notChecked := func(err error) {
		sandboxesNotChecked(r, err.Error(), "correct the cause and run nullify selfhosted doctor again")
	}
	if !values.runsSandboxes() {
		r.skip(sandboxIsolationCheck, noSandboxes)
		r.skip(sandboxPortCheck, noSandboxes)
		return
	}
	if !values.Advanced.NetworkPolicy.Enabled {
		sandboxesNotChecked(r, "advanced.networkPolicy.enabled is false, so the release has no rules for the sandboxes", "set advanced.networkPolicy.enabled to true")
		return
	}

	targets, err := readSandboxProbeTargets(ctx, k)
	if err != nil {
		notChecked(err)
		return
	}
	scheduling, err := readSandboxScheduling(ctx, k)
	if err != nil {
		notChecked(err)
		return
	}
	if scheduling.resolver == "" {
		r.notChecked(sandboxIsolationCheck, "the release names no resolver for its sandboxes, and the test needs one", "upgrade the release and run nullify selfhosted doctor again")
		r.skip(sandboxPortCheck, "the release has no resolver for its sandboxes")
		return
	}
	control, err := sandboxResolver(ctx, k, scheduling.resolver)
	if err != nil {
		notChecked(err)
		return
	}
	resolvers, resolversErr := readSandboxResolverPods(ctx, k, scheduling.resolver)
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", name(k.release, "api")); err != nil {
		notChecked(fmt.Errorf("read the api Deployment for the probe Pod: %w", err))
		return
	}

	manifest, err := sandboxProbePod(k.release, deployment.Spec.Template, scheduling, control, resolvers, targets)
	if err != nil {
		notChecked(err)
		return
	}
	output, err := runNetworkProbe(ctx, k.in(values.jobsNamespace(k.namespace)), manifest)
	if err != nil {
		notChecked(err)
		return
	}
	for _, result := range sandboxIsolationResults(output, control, len(targets)) {
		r.add(result)
	}

	var stillReady []string
	if resolversErr == nil {
		stillReady, resolversErr = readSandboxResolverPods(ctx, k, scheduling.resolver)
	}
	if resolversErr != nil {
		r.notChecked(sandboxPortCheck, resolversErr.Error(), "correct the cause and run nullify selfhosted doctor again")
		return
	}
	r.add(sandboxPortResult(output, resolvers, stillReady))
}

// sandboxesNotChecked adds the rows of the sandbox test when it did not run.
func sandboxesNotChecked(r *report, why, fix string) {
	r.notChecked(sandboxIsolationCheck, why, fix)
	r.notChecked(sandboxPortCheck, why, fix)
}

// testInstalledSandboxes runs the isolation test once after an install and adds
// its rows to r. A row fails when the sandboxes of the release do not start. An
// exposure and a closed resolver port are warnings, because the install is
// done; doctor fails on them. The first Ctrl-C ends the test and deletes its Pod.
func testInstalledSandboxes(ctx context.Context, k *kube, values *chartValues, r *report) error {
	ctx, stop := interruptible(ctx)
	defer stop()

	found := &report{out: io.Discard, table: true}
	probeSandboxIsolation(ctx, k, values, found)
	if err := interruption(ctx); err != nil {
		return fmt.Errorf("the test of its sandboxes stopped: %w (nullify selfhosted doctor runs it again)", err)
	}

	for _, result := range found.results {
		if result.check != sandboxIsolationCheck && result.status == statusFail {
			result.status = statusWarn
		}
		r.add(result)
	}
	return nil
}

// sandboxIsolationResults judges the log of the probe Pod: whether the release
// starts its sandboxes, and which other addresses the Pod reaches. A target
// that the probe reached counts also when the probe did not run to its end.
func sandboxIsolationResults(output, control string, targets int) []checkResult {
	reached, done := parseSandboxProbe(output)
	var refused, exposed []string
	for _, target := range reached {
		if strings.HasPrefix(target, sandboxReleaseTarget+" ") {
			refused = append(refused, target)
		} else {
			exposed = append(exposed, target)
		}
	}

	result := checkResult{check: sandboxIsolationCheck}
	switch {
	case len(refused) > 0:
		result.status = statusFail
		result.detail = "a Pod with the labels of a sandbox reaches " + strings.Join(refused, ", ") + ", so the release refuses to start every sandbox"
		result.fix = sandboxIsolationFix
	case done && len(exposed) > 0:
		result.status = statusPass
		result.detail = "a Pod with the labels of a sandbox does not reach the Kubernetes API Service, which the release tests before it starts a sandbox"
	case done:
		result.status = statusPass
		result.detail = fmt.Sprintf("a Pod with the labels of a sandbox reaches none of %d Kubernetes API, kubelet, node SSH and metadata addresses", targets)
	case strings.Contains(output, sandboxProbeNoNetwork):
		result.status = statusNotChecked
		result.detail = "the probe Pod does not reach the resolver of the sandboxes (" + control + "), so its blocked connections prove nothing"
		result.fix = "nullify selfhosted status shows whether the sandbox-dns Pods run; then run nullify selfhosted doctor again"
	default:
		result.status = statusNotChecked
		result.detail = "the probe Pod did not run to its end: " + cell(output)
		result.fix = "run nullify selfhosted doctor again"
	}
	if len(exposed) == 0 {
		return []checkResult{result}
	}

	return []checkResult{result, {check: sandboxExposureCheck, status: statusFail, fix: sandboxIsolationFix,
		detail: "a Pod with the labels of a sandbox reaches " + strings.Join(exposed, ", ") +
			"; the release does not test these addresses, so it starts sandboxes, and the code of a scanned repository can connect to them"}}
}

// sandboxPortResult judges the log of the probe Pod: a sandbox must reach every
// ready resolver Pod over TCP, because the Service can choose each of them.
// resolvers were ready before the probe and stillReady after it. A Pod that is
// not in both lists proves nothing, because it stopped or started in between.
func sandboxPortResult(output string, resolvers, stillReady []string) checkResult {
	if len(resolvers) == 0 {
		return checkResult{check: sandboxPortCheck, status: statusSkip, detail: "the release has no ready Pod of the sandbox resolver"}
	}
	lines := strings.Split(strings.ReplaceAll(output, "\r", ""), "\n")
	var open, closed, unknown []string
	for _, address := range resolvers {
		switch {
		case !slices.Contains(stillReady, address):
		case slices.Contains(lines, sandboxResolverOpen+address):
			open = append(open, address)
		case slices.Contains(lines, sandboxResolverClosed+address):
			closed = append(closed, address)
		default:
			unknown = append(unknown, address)
		}
	}
	again := "run nullify selfhosted doctor again"
	switch {
	case len(closed) > 0:
		return checkResult{check: sandboxPortCheck, status: statusFail, fix: sandboxPortFix,
			detail: "a Pod with the labels of a sandbox does not reach the sandbox resolver at " + strings.Join(closed, ", ") + "; newer releases require this port for sandboxes"}
	case len(unknown) > 0:
		return checkResult{check: sandboxPortCheck, status: statusNotChecked, detail: "the probe Pod did not run to its end: " + cell(output), fix: again}
	case len(open) == 0:
		return checkResult{check: sandboxPortCheck, status: statusNotChecked, detail: "the Pods of the sandbox resolver changed during the test", fix: again}
	}
	return checkResult{check: sandboxPortCheck, status: statusPass, detail: "a Pod with the labels of a sandbox reaches the sandbox resolver at " + strings.Join(open, ", ")}
}

func readSandboxProbeTargets(ctx context.Context, k *kube) ([]sandboxProbeTarget, error) {
	var service kubernetesAPIService
	if err := k.in("default").getJSON(ctx, &service, "service", "kubernetes"); err != nil {
		return nil, fmt.Errorf("read the Kubernetes API Service: %w", err)
	}
	var slices kubernetesEndpointSlices
	if err := k.in("default").getJSON(ctx, &slices, "endpointslices", "--selector", "kubernetes.io/service-name=kubernetes"); err != nil {
		return nil, fmt.Errorf("read the Kubernetes API endpoints: %w", err)
	}
	var nodes clusterNodes
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		return nil, fmt.Errorf("read the nodes: %w", err)
	}
	return sandboxProbeTargets(service, slices, nodes)
}

// sandboxProbeTargets lists the addresses that no sandbox guest may reach: the
// Kubernetes API Service and endpoints, the kubelet and SSH port of the first
// sandboxProbeNodes nodes, and the instance metadata service. It leaves out
// IPv6 addresses, and returns an error when the cluster has no IPv4 address of
// the API or of a node, because the probe would then prove nothing.
func sandboxProbeTargets(service kubernetesAPIService, slices kubernetesEndpointSlices, nodes clusterNodes) ([]sandboxProbeTarget, error) {
	var targets []sandboxProbeTarget
	if isIPv4(service.Spec.ClusterIP) {
		targets = append(targets, sandboxProbeTarget{sandboxReleaseTarget, service.Spec.ClusterIP, 443})
	}
	for _, slice := range slices.Items {
		if slice.AddressType != "IPv4" || len(slice.Ports) == 0 {
			continue
		}
		for _, endpoint := range slice.Endpoints {
			for _, address := range endpoint.Addresses {
				targets = append(targets, sandboxProbeTarget{"kubernetes-api-endpoint", address, slice.Ports[0].Port})
			}
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: the Kubernetes API has no IPv4 address, and the probe tests IPv4 only", ErrInvalidOption)
	}

	tested := 0
	for _, node := range nodes.Items {
		for _, address := range node.Status.Addresses {
			if tested == sandboxProbeNodes || address.Type != "InternalIP" || !isIPv4(address.Address) {
				continue
			}
			tested++
			targets = append(targets,
				sandboxProbeTarget{"kubelet-" + node.Metadata.Name, address.Address, 10250},
				sandboxProbeTarget{"ssh-" + node.Metadata.Name, address.Address, 22})
		}
	}
	if tested == 0 {
		return nil, fmt.Errorf("%w: no node has an internal IPv4 address, and the probe tests IPv4 only", ErrInvalidOption)
	}
	return append(targets, sandboxProbeTarget{"instance-metadata", "169.254.169.254", 80}), nil
}

func isIPv4(address string) bool {
	ip := net.ParseIP(address)
	return ip != nil && ip.To4() != nil
}

func readSandboxScheduling(ctx context.Context, k *kube) (sandboxScheduling, error) {
	var config manifestObject
	if err := k.getJSON(ctx, &config, "configmap", name(k.release, "config")); err != nil {
		return sandboxScheduling{}, fmt.Errorf("read the release configuration: %w", err)
	}
	return sandboxSchedulingFrom(config.Data)
}

func sandboxSchedulingFrom(data map[string]string) (sandboxScheduling, error) {
	scheduling := sandboxScheduling{
		runtimeClass:   data["NULLIFY_SANDBOX_RUNTIME_CLASS"],
		serviceAccount: data["NULLIFY_SANDBOX_SERVICE_ACCOUNT"],
		resolver:       data["NULLIFY_SANDBOX_DNS_SERVICE"],
	}
	if raw := strings.TrimSpace(data["NULLIFY_SANDBOX_NODE_SELECTOR"]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &scheduling.nodeSelector); err != nil {
			return sandboxScheduling{}, fmt.Errorf("decode NULLIFY_SANDBOX_NODE_SELECTOR: %w", err)
		}
	}
	if raw := strings.TrimSpace(data["NULLIFY_SANDBOX_TOLERATIONS"]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &scheduling.tolerations); err != nil {
			return sandboxScheduling{}, fmt.Errorf("decode NULLIFY_SANDBOX_TOLERATIONS: %w", err)
		}
	}
	return scheduling, nil
}

// sandboxResolver returns the address of the DNS Service of the sandboxes.
func sandboxResolver(ctx context.Context, k *kube, service string) (string, error) {
	namespace, serviceName, found := strings.Cut(service, "/")
	if !found {
		return "", fmt.Errorf("%w: the release names no resolver for its sandboxes (NULLIFY_SANDBOX_DNS_SERVICE)", ErrReleaseMissing)
	}
	var resolver kubernetesAPIService
	if err := k.in(namespace).getJSON(ctx, &resolver, "service", serviceName); err != nil {
		return "", fmt.Errorf("read the resolver of the sandboxes: %w", err)
	}
	if !isIPv4(resolver.Spec.ClusterIP) {
		return "", fmt.Errorf("%w: the resolver of the sandboxes has no IPv4 address, and the probe tests IPv4 only", ErrInvalidOption)
	}
	return net.JoinHostPort(resolver.Spec.ClusterIP, "53"), nil
}

// readSandboxResolverPods returns the address of each ready Pod of service, with
// the port that it listens on for DNS over TCP. It leaves out IPv6 addresses.
func readSandboxResolverPods(ctx context.Context, k *kube, service string) ([]string, error) {
	namespace, serviceName, _ := strings.Cut(service, "/")
	var endpoints kubernetesEndpointSlices
	if err := k.in(namespace).getJSON(ctx, &endpoints, "endpointslices", "--selector", "kubernetes.io/service-name="+serviceName); err != nil {
		return nil, fmt.Errorf("read the Pods of the sandbox resolver: %w", err)
	}

	var addresses []string
	for _, slice := range endpoints.Items {
		for _, port := range slice.Ports {
			if slice.AddressType != "IPv4" || port.Name != sandboxResolverPort {
				continue
			}
			for _, endpoint := range slice.Endpoints {
				if endpoint.Conditions.Ready != nil && !*endpoint.Conditions.Ready {
					continue
				}
				for _, address := range endpoint.Addresses {
					addresses = append(addresses, net.JoinHostPort(address, strconv.Itoa(port.Port)))
				}
			}
		}
	}
	return addresses, nil
}

// sandboxProbePod is the Pod that tests the isolation of a sandbox guest.
func sandboxProbePod(release string, template podTemplate, scheduling sandboxScheduling, control string, resolvers []string, targets []sandboxProbeTarget) (map[string]any, error) {
	addresses := make([]string, 0, len(targets))
	for _, target := range targets {
		addresses = append(addresses, target.String())
	}

	return networkProbePod(release, template, scheduling, networkProbe{
		name: "sandbox-probe", class: sandboxProbeClass, script: sandboxProbeScript,
		env: map[string]string{"CONTROL": control, "RESOLVERS": strings.Join(resolvers, " "), "TARGETS": strings.Join(addresses, " ")},
	})
}

// networkProbe is a script that runs in a Pod with the network of a job class.
type networkProbe struct {
	name   string
	class  string
	script string
	env    map[string]string
}

// networkProbePod is the Pod of probe: the labels of its job class, the runtime
// class, nodes and ServiceAccount of scheduling, without a ServiceAccount token,
// and the schema-runner image (nc, wget) of the api Deployment with its pull
// secrets and security contexts.
func networkProbePod(release string, template podTemplate, scheduling sandboxScheduling, probe networkProbe) (map[string]any, error) {
	schemaWait := namedContainer(template.Spec, "initContainers", "wait-for-schema")
	if schemaWait == nil {
		return nil, fmt.Errorf("%w: the api Deployment has no wait-for-schema init container", ErrReleaseMissing)
	}
	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return nil, fmt.Errorf("name the probe Pod: %w", err)
	}
	env := make([]any, 0, len(probe.env))
	for _, key := range sortedKeys(probe.env) {
		env = append(env, map[string]any{"name": key, "value": probe.env[key]})
	}

	spec := map[string]any{
		"restartPolicy":                 "Never",
		"activeDeadlineSeconds":         600,
		"automountServiceAccountToken":  false,
		"enableServiceLinks":            false,
		"terminationGracePeriodSeconds": 1,
		"containers": []any{map[string]any{
			"name":            "probe",
			"image":           schemaWait["image"],
			"imagePullPolicy": schemaWait["imagePullPolicy"],
			"command":         []any{"sh", "-c", probe.script},
			"env":             env,
			"securityContext": schemaWait["securityContext"],
			"resources": map[string]any{
				"requests": map[string]any{"cpu": "50m", "memory": "64Mi"},
				"limits":   map[string]any{"memory": "128Mi"},
			},
		}},
	}
	if scheduling.runtimeClass != "" {
		spec["runtimeClassName"] = scheduling.runtimeClass
	}
	if len(scheduling.nodeSelector) > 0 {
		spec["nodeSelector"] = scheduling.nodeSelector
	}
	if len(scheduling.tolerations) > 0 {
		spec["tolerations"] = scheduling.tolerations
	}
	if scheduling.serviceAccount != "" {
		spec["serviceAccountName"] = scheduling.serviceAccount
	}
	for _, key := range []string{"imagePullSecrets", "securityContext"} {
		if value, ok := template.Spec[key]; ok {
			spec[key] = value
		}
	}

	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":   name(release, probe.name+"-"+hex.EncodeToString(suffix)),
			"labels": map[string]any{"nullify.io/job-class": probe.class, "nullify.io/job-owner": release},
		},
		"spec": spec,
	}, nil
}

// runNetworkProbe says what it does, creates the probe Pod in the namespace of
// k, waits until it ends and returns its log. It deletes the Pod in every case.
func runNetworkProbe(ctx context.Context, k *kube, manifest map[string]any) (string, error) {
	metadata := manifest["metadata"].(map[string]any)
	pod := metadata["name"].(string)
	data, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("encode the probe Pod: %w", err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: starting Pod %s, with the labels of the job class %s, to test its network: about 1 minute, and 7 at most when the Pod waits for a node\n", pod, metadata["labels"].(map[string]any)["nullify.io/job-class"])
	box := &toolbox{k: k, pod: pod}
	defer box.stop(ctx)
	if err := k.apply(ctx, data); err != nil {
		return "", fmt.Errorf("create the probe Pod: %w", err)
	}

	if err := waitSandboxProbe(ctx, box, time.Now().Add(sandboxProbeLimit)); err != nil {
		return "", fmt.Errorf("the probe Pod %s did not finish: %w", pod, err)
	}
	logs, err := k.kubectlIn(ctx, "logs", pod)
	if err != nil {
		return "", fmt.Errorf("read the log of the probe Pod %s: %w", pod, err)
	}
	return string(logs), nil
}

// waitSandboxProbe waits until the probe Pod succeeded or failed. It stops
// early when two reads, 15 seconds apart, find a reason why the Pod does not
// start, for example an image that the node cannot pull. A Pod that no node
// accepts may wait until the deadline, because a node autoscaler can add a node.
func waitSandboxProbe(ctx context.Context, box *toolbox, deadline time.Time) error {
	var previous podBlock
	for {
		_, waitErr := box.k.kubectlIn(ctx, "wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/"+box.pod, "--timeout=15s")
		if waitErr == nil || ctx.Err() != nil || !strings.Contains(waitErr.Error(), "timed out waiting for the condition") {
			return waitErr
		}
		phase, err := box.k.kubectlIn(ctx, "get", "pod", box.pod, "--output=jsonpath={.status.phase}")
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(phase)) == "Failed" {
			return nil
		}

		block := box.startBlock(ctx)
		late := time.Now().After(deadline)
		again := previous.reason != "" && !previous.unschedulable
		switch {
		case block.reason != "" && (late || again && !block.unschedulable):
			return fmt.Errorf("%w: %s", ErrPodBlocked, block.reason)
		case late:
			return waitErr
		case block.reason != "" && previous.reason == "":
			_, _ = fmt.Fprintf(box.k.stderr, "nullify selfhosted: Pod %s does not start yet: %s\n", box.pod, block.reason)
		}
		previous = block
	}
}

// parseSandboxProbe returns the targets that the probe reached, and whether it
// ran to its end.
func parseSandboxProbe(output string) ([]string, bool) {
	var reached []string
	done := false
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if target, ok := strings.CutPrefix(line, "reached "); ok {
			reached = append(reached, target)
		}
		done = done || line == sandboxProbeDone
	}
	return reached, done
}
