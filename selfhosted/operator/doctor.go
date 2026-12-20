package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// minimumMinor is the lowest Kubernetes 1.x minor version the chart accepts
// (Chart.yaml kubeVersion).
const minimumMinor = 30

// minimumHelm is the lowest Helm version that has helm get metadata and helm
// upgrade --reset-then-reuse-values.
const (
	minimumHelm      = "3.14"
	minimumHelmMajor = 3
	minimumHelmMinor = 14
)

const guestKey = "sandbox-guest-key"

// guestKeyPattern is what the sandbox launchers accept as the guest key.
var guestKeyPattern = regexp.MustCompile(`^[A-Za-z0-9]{32,}\n?$`)

// enforcingCNIs are pod name prefixes of network plugins that enforce
// NetworkPolicy whenever they run. The Amazon VPC CNI is not one: its network
// policy agent runs in every aws-node Pod but enforces only with
// enableNetworkPolicy on (vpcCNI).
var enforcingCNIs = []string{"calico", "cilium", "antrea", "weave-net", "kube-router", "azure-npm", "anetd", "canal"}

// nonEnforcingCNIs are network plugins that ignore NetworkPolicy.
var nonEnforcingCNIs = []string{"kube-flannel", "flannel"}

const cniCheck = "network policy enforcement"

const podENIFix = `set ENABLE_POD_ENI to "true" in the configuration of the vpc-cni add-on`

// preflight checks that the cluster can run the release the values describe.
func preflight(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !checkCluster(ctx, k, r) {
		return
	}
	checkPlatform(values, r)
	checkWebhooks(values, r)
	checkAlertCoverage(values, r)
	checkAlertReceivers(values, r)
	checkSandboxDNS(ctx, k, values, r)
	checkSCMPrivateRanges(ctx, k, values, r)
	if values.Advanced.NetworkPolicy.Enabled {
		checkCNI(ctx, k, values, r)
		checkKubeAPIEgress(ctx, k, values, r)
	}
	checkStorage(ctx, k, values, r)
	checkRuntimeClasses(ctx, k, values, r)
	checkIngress(ctx, k, values, r)
	checkReferences(ctx, k, values, r)
	checkSecretPlans(ctx, k, values, r)
	checkIdentity(values, r)
	checkPlatformIdentity(values, r)
	checkTerraformModule(values, r)
	checkLoadBalancers(ctx, k, values, r)
	checkSourceControl(ctx, values, r)
	checkLicense(ctx, k, values, r)
	checkCapacity(ctx, k, values, r)
	checkJobRoom(ctx, k, values, r)
	checkAI(values, r)
	checkInstalledPentestModel(ctx, k, values, r)
}

// checkCluster runs the checks that need no values.
func checkCluster(ctx context.Context, k *kube, r *report) bool {
	checkTools(ctx, r)
	if !checkServerVersion(ctx, k, r) {
		return false
	}
	checkNamespace(ctx, k, r)
	return true
}

// checkPlatform checks that platform names a known cluster platform.
func checkPlatform(values *chartValues, r *report) {
	if !slices.Contains(platforms, values.Platform) {
		r.add(checkResult{check: "platform", status: statusFail, detail: fmt.Sprintf("%q is not one of %s", values.Platform, strings.Join(platforms, ", ")),
			fix: "set platform in the values file"})
		return
	}
	r.pass("platform", values.Platform)
}

type serviceList struct {
	Items []struct {
		Metadata struct {
			Name      string            `json:"name"`
			Namespace string            `json:"namespace"`
			Labels    map[string]string `json:"labels"`
		} `json:"metadata"`
		Spec struct {
			ClusterIP string `json:"clusterIP"`
		} `json:"spec"`
	} `json:"items"`
}

// servicesAt lists the Services of the cluster at the address, except the
// sandbox resolver of the release.
func servicesAt(list serviceList, address, release string) []string {
	var taken []string
	for _, item := range list.Items {
		labels := item.Metadata.Labels
		if item.Spec.ClusterIP != address || (labels["app.kubernetes.io/instance"] == release && labels["app.kubernetes.io/component"] == "sandbox-dns") {
			continue
		}
		taken = append(taken, item.Metadata.Namespace+"/"+item.Metadata.Name)
	}
	return taken
}

// checkSandboxDNS checks the optional fixed ClusterIP of the sandbox
// resolver: required with Firecracker sandboxes, and not the address of
// another Service. With no fixed address the launcher reads the ClusterIP of
// the resolver Service.
func checkSandboxDNS(ctx context.Context, k *kube, values *chartValues, r *report) {
	const check = "advanced.sandbox.dns.clusterIP"
	address := values.Advanced.Sandbox.DNS.ClusterIP
	if address == "" {
		if values.Advanced.Sandbox.Runtime == "firecracker" {
			r.add(checkResult{check: check, status: statusFail, detail: "empty with advanced.sandbox.runtime firecracker",
				fix: "set a free IP address of the Service CIDR that the Firecracker hosts reach (for example x.y.0.53 when the kubernetes Service is x.y.0.1)"})
			return
		}
		r.pass(check, "not set: the launcher reads the ClusterIP of the resolver Service")
		return
	}
	var list serviceList
	if err := k.getJSON(ctx, &list, "services", "--all-namespaces"); err != nil {
		r.fail(check, err.Error())
		return
	}
	if taken := servicesAt(list, address, k.release); len(taken) > 0 {
		r.add(checkResult{check: check, status: statusWarn, detail: address + " is the ClusterIP of " + strings.Join(taken, ", "),
			fix: "pick a free IP address of the Service CIDR"})
		return
	}
	r.pass(check, address+" is free")
}

// checkSCMPrivateRanges fails a Bitbucket Data Center or Azure DevOps Server
// private range that holds a Service or Pod address of the cluster: the
// workloads dial any address of a declared range, so an admin could point
// them at the database and the platform Services. Pods on the host network
// have node addresses and do not count.
func checkSCMPrivateRanges(ctx context.Context, k *kube, values *chartValues, r *report) {
	declared := map[string][]string{
		"advanced.scm.bitbucketDataCenter.privateCIDRs": values.Advanced.SCM.BitbucketDataCenter.PrivateCIDRs,
		"advanced.scm.azureDevOpsServer.privateCIDRs":   values.Advanced.SCM.AzureDevOpsServer.PrivateCIDRs,
	}
	if len(slices.Concat(slices.Collect(maps.Values(declared))...)) == 0 {
		return
	}
	var services serviceList
	if err := k.getJSON(ctx, &services, "services", "--all-namespaces"); err != nil {
		r.fail("scm private ranges", err.Error())
		return
	}
	var pods podAddressList
	if err := k.getJSON(ctx, &pods, "pods", "--all-namespaces"); err != nil {
		r.fail("scm private ranges", err.Error())
		return
	}
	for _, result := range scmRangeResults(declared, services, pods) {
		r.add(result)
	}
}

type podAddressList struct {
	Items []struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			HostNetwork bool `json:"hostNetwork"`
		} `json:"spec"`
		Status struct {
			PodIP string `json:"podIP"`
		} `json:"status"`
	} `json:"items"`
}

func scmRangeResults(declared map[string][]string, services serviceList, pods podAddressList) []checkResult {
	type address struct{ ip, owner string }
	var addresses []address
	for _, item := range services.Items {
		addresses = append(addresses, address{item.Spec.ClusterIP, "Service " + item.Metadata.Namespace + "/" + item.Metadata.Name})
	}
	for _, item := range pods.Items {
		if !item.Spec.HostNetwork {
			addresses = append(addresses, address{item.Status.PodIP, "Pod " + item.Metadata.Namespace + "/" + item.Metadata.Name})
		}
	}
	var results []checkResult
	for _, option := range slices.Sorted(maps.Keys(declared)) {
		for _, cidr := range declared[option] {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				results = append(results, checkResult{check: option, status: statusFail, detail: fmt.Sprintf("%q is not a CIDR", cidr)})
				continue
			}
			inside := slices.IndexFunc(addresses, func(a address) bool {
				ip, err := netip.ParseAddr(a.ip)
				return err == nil && prefix.Contains(ip)
			})
			if inside >= 0 {
				results = append(results, checkResult{check: option, status: statusFail,
					detail: fmt.Sprintf("%s holds %s of the cluster (%s)", cidr, addresses[inside].ip, addresses[inside].owner),
					fix:    "list only the addresses of the servers, outside the pod and Service ranges of the cluster"})
				continue
			}
			results = append(results, checkResult{check: option, status: statusPass, detail: cidr + " holds no address of the cluster"})
		}
	}
	return results
}

// checkWebhooks checks how webhook events reach the install.
func checkWebhooks(values *chartValues, r *report) {
	switch values.Webhooks {
	case "direct":
		origin := values.appURL()
		if values.Exposure.Webhooks.Host != "" {
			origin = "https://" + values.Exposure.Webhooks.Host
		}
		r.pass("webhooks", "direct: the git servers send events to "+origin+githubWebhookPath)
	case "relay":
		r.pass("webhooks", "relay: the install reads the GitHub deliveries and the changes of each relay connection")
	default:
		r.add(checkResult{check: "webhooks", status: statusFail, detail: fmt.Sprintf("%q is not direct or relay", values.Webhooks), fix: "set webhooks in the values file"})
	}
}

func checkAlertCoverage(values *chartValues, r *report) {
	if values.Observability.Mode != "otlp" || !values.Observability.Alerting.Enabled {
		return
	}
	var omissions []string
	if values.Observability.OTLP.LogSelector == "" {
		omissions = append(omissions, "log alerts (observability.otlp.logSelector)")
	}
	if !values.Advanced.Observability.Scrape.KubeStateMetrics.Enabled {
		omissions = append(omissions, "workload alerts (advanced.observability.scrape.kubeStateMetrics.enabled)")
	}
	if !values.Advanced.Observability.Scrape.Kubelet.Enabled {
		omissions = append(omissions, "volume capacity alerts (advanced.observability.scrape.kubelet.enabled)")
	}
	if len(omissions) > 0 {
		r.add(checkResult{check: "alert coverage", status: statusWarn, detail: "omitted " + strings.Join(omissions, ", "),
			fix: "configure sources that your observability backend receives and enable their matching alert settings"})
	}
}

// checkAlertReceivers warns when the Grafana of the release has nobody to send
// an alert to. A chart without receivers has no such option.
func checkAlertReceivers(values *chartValues, r *report) {
	const check = "alert receivers"
	alerting := values.Observability.Alerting
	if values.Observability.Mode != "bundled" || !alerting.Enabled || alerting.Receivers == nil {
		return
	}

	if alerting.Receivers["critical"].empty() && alerting.Receivers["warning"].empty() {
		r.add(checkResult{check: check, status: statusWarn, detail: "none: alerts show in Grafana only, and nobody is told when the install has a fault",
			fix: "make a Secret with the key url (Slack or a webhook) or integration-key (PagerDuty) and name it in observability.alerting.receivers.critical, for example with slackWebhookSecret"})
		return
	}

	np := values.Advanced.NetworkPolicy
	if np.Enabled && np.AllowExternalEgress != nil && !*np.AllowExternalEgress && len(np.AllowedEgressCIDRs) == 0 {
		r.add(checkResult{check: check, status: statusWarn, detail: "the NetworkPolicies close every external address, so Grafana cannot reach the receiver",
			fix: "use a receiver on your network and add its CIDR to advanced.networkPolicy.allowedEgressCIDRs"})
		return
	}
	r.pass(check, "set; this check does not send a test alert")
}

func checkTools(ctx context.Context, r *report) {
	for _, tool := range []struct{ name, args string }{{"helm", "version --short"}, {"kubectl", "version --client --output=yaml"}} {
		if err := requireTools(tool.name); err != nil {
			r.fail(tool.name, err.Error())
			continue
		}
		out, err := capture(ctx, nil, tool.name+" version", tool.name, strings.Fields(tool.args)...)
		if err != nil {
			r.fail(tool.name, err.Error())
			continue
		}
		version := strings.TrimSpace(string(out))
		if match := regexp.MustCompile(`gitVersion: (\S+)`).FindStringSubmatch(version); match != nil {
			version = match[1]
		}
		if tool.name == "helm" {
			if result, ok := helmVersionResult(version); !ok {
				r.add(result)
				continue
			}
		}
		r.pass(tool.name, version)
	}
}

var helmVersionPattern = regexp.MustCompile(`v?(\d+)\.(\d+)`)

// helmVersionResult fails for a Helm older than minimumHelm. The doctor reads
// the chart of an installed release with helm get metadata, and upgrade passes
// --reset-then-reuse-values, which older versions lack. An output that holds
// no version passes.
func helmVersionResult(version string) (checkResult, bool) {
	match := helmVersionPattern.FindStringSubmatch(version)
	if match == nil {
		return checkResult{}, true
	}
	major, _ := strconv.Atoi(match[1])
	minor, _ := strconv.Atoi(match[2])
	if major > minimumHelmMajor || (major == minimumHelmMajor && minor >= minimumHelmMinor) {
		return checkResult{}, true
	}
	return checkResult{check: "helm", status: statusFail, detail: fmt.Sprintf("%s is older than %s: it has no helm get metadata or helm upgrade --reset-then-reuse-values, which the CLI needs", version, minimumHelm),
		fix: "install Helm " + minimumHelm + " or later (https://helm.sh/docs/intro/install/)"}, false
}

func checkServerVersion(ctx context.Context, k *kube, r *report) bool {
	out, err := k.kubectl(ctx, "version", "--output=json")
	var version struct {
		Server *struct {
			Major      string `json:"major"`
			Minor      string `json:"minor"`
			GitVersion string `json:"gitVersion"`
		} `json:"serverVersion"`
	}
	if jsonErr := json.Unmarshal(out, &version); err != nil || jsonErr != nil || version.Server == nil {
		r.add(checkResult{check: "cluster reachable", status: statusFail, detail: fmt.Sprintf("kubectl cannot reach the cluster: %v", err),
			fix: "kubectl config get-contexts lists the contexts; pass --kube-context or --kubeconfig, and check the VPN and the credentials"})
		return false
	}
	minor, err := strconv.Atoi(strings.TrimRight(version.Server.Minor, "+"))
	if version.Server.Major != "1" || err != nil || minor < minimumMinor {
		r.fail("kubernetes version", fmt.Sprintf("%s; the chart needs 1.%d or later", version.Server.GitVersion, minimumMinor))
		return true
	}
	r.pass("kubernetes version", version.Server.GitVersion)
	return true
}

func checkNamespace(ctx context.Context, k *kube, r *report) {
	var namespace struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	out, err := k.kubectl(ctx, "get", "namespace", k.namespace, "--ignore-not-found", "--output=json")
	if err != nil {
		r.fail("namespace", err.Error())
		return
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		r.warn("namespace", k.namespace+" does not exist; nullify selfhosted install creates it with Pod Security restricted")
		return
	}
	if err := json.Unmarshal(out, &namespace); err != nil {
		r.fail("namespace", "decode namespace: "+err.Error())
		return
	}
	if level := namespace.Metadata.Labels["pod-security.kubernetes.io/enforce"]; level != "restricted" {
		r.warn("namespace pod security", fmt.Sprintf("%s enforces %q; the release needs restricted (label pod-security.kubernetes.io/enforce=restricted)", k.namespace, level))
		return
	}
	r.pass("namespace pod security", k.namespace+" enforces restricted")
}

func checkCNI(ctx context.Context, k *kube, values *chartValues, r *report) {
	r.add(clusterCNI(ctx, k, values))
}

// clusterCNI reads the network plugin of the cluster and judges it for values.
func clusterCNI(ctx context.Context, k *kube, values *chartValues) checkResult {
	network, err := readClusterNetwork(ctx, k)
	if err != nil {
		return checkResult{check: cniCheck, status: statusFail, detail: err.Error()}
	}
	return cniEnforcement(network.names, network.daemonSet, network.configMap, values)
}

// clusterNetwork is what the cluster shows of its network plugins: the pod
// and container names, and the aws-node DaemonSet and amazon-vpc-cni
// ConfigMap, empty when absent.
type clusterNetwork struct {
	names                []string
	daemonSet, configMap []byte
}

func readClusterNetwork(ctx context.Context, k *kube) (clusterNetwork, error) {
	out, err := k.kubectl(ctx, "get", "pods", "--all-namespaces", "--output=jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{range .spec.containers[*]}{.name}{\"\\n\"}{end}{end}")
	if err != nil {
		return clusterNetwork{}, fmt.Errorf("cannot list the pods of the cluster: %w", err)
	}
	daemonSet, err := k.kubectl(ctx, "get", "daemonset", "aws-node", "--namespace", "kube-system", "--ignore-not-found", "--output=json")
	if err != nil {
		return clusterNetwork{}, fmt.Errorf("cannot read the aws-node DaemonSet: %w", err)
	}
	configMap, err := k.kubectl(ctx, "get", "configmap", "amazon-vpc-cni", "--namespace", "kube-system", "--ignore-not-found", "--output=json")
	if err != nil {
		return clusterNetwork{}, fmt.Errorf("cannot read the amazon-vpc-cni ConfigMap: %w", err)
	}
	return clusterNetwork{names: strings.Fields(string(out)), daemonSet: daemonSet, configMap: configMap}, nil
}

// vpcCNIAlone reports a cluster whose only network plugin is the Amazon VPC
// CNI: no plugin that enforces NetworkPolicy, such as Calico or Cilium, runs
// beside it.
func (n clusterNetwork) vpcCNIAlone() bool {
	return runningPlugin(n.names, enforcingCNIs) == "" && len(strings.TrimSpace(string(n.daemonSet))) > 0
}

// runningPlugin returns the first of prefixes that starts one of names, or "".
func runningPlugin(names, prefixes []string) string {
	for _, n := range names {
		for _, prefix := range prefixes {
			if strings.HasPrefix(n, prefix) {
				return prefix
			}
		}
	}
	return ""
}

// reviseUpgrade returns the changes to the preflight rows of an upgrade and of
// a change of the values.
func reviseUpgrade(ctx context.Context, k *kube) func(checkResult) checkResult {
	return func(result checkResult) checkResult {
		return allowInstalledSandboxFault(ctx, k, madeBySecretsInit(result))
	}
}

// allowInstalledSandboxFault makes the row of a network plugin that leaves the
// sandboxes open a warning when the installed release has the same fault: the
// change does not make it worse, and can be the change that corrects something
// else. A change that introduces the fault still fails.
func allowInstalledSandboxFault(ctx context.Context, k *kube, result checkResult) checkResult {
	if result.check != cniCheck || result.status != statusFail || !slices.Contains([]string{sandboxIsolationFix, podENIFix}, result.fix) {
		return result
	}
	installed, err := installedRelease(ctx, k)
	if err != nil {
		result.detail += "; the installed release cannot be read, so this change may introduce it: " + err.Error()
		return result
	}
	if installed.Advanced.NetworkPolicy.Enabled && clusterCNI(ctx, k, installed).status == statusFail {
		result.status = statusWarn
		result.detail += "; the installed release has this fault already, so it does not stop this change"
	}
	return result
}

// vpcCNI is the network policy state of the Amazon VPC CNI: enableNetworkPolicy
// of the add-on sets --enable-network-policy=true on the aws-eks-nodeagent
// container of the aws-node DaemonSet and enable-network-policy-controller in
// the amazon-vpc-cni ConfigMap. The agent enforces nothing without both.
// podENI is ENABLE_POD_ENI of the aws-node container, which security groups
// for Pods need.
type vpcCNI struct {
	installed  bool
	agent      bool
	controller bool
	podENI     bool
}

func vpcCNIOf(daemonSet, configMap []byte) (vpcCNI, error) {
	if len(strings.TrimSpace(string(daemonSet))) == 0 {
		return vpcCNI{}, nil
	}
	var ds struct {
		Spec struct {
			Template struct {
				Spec struct {
					Containers []struct {
						Name string   `json:"name"`
						Args []string `json:"args"`
						Env  []struct {
							Name  string `json:"name"`
							Value string `json:"value"`
						} `json:"env"`
					} `json:"containers"`
				} `json:"spec"`
			} `json:"template"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(daemonSet, &ds); err != nil {
		return vpcCNI{}, fmt.Errorf("decode the aws-node DaemonSet: %w", err)
	}
	state := vpcCNI{installed: true}
	for _, container := range ds.Spec.Template.Spec.Containers {
		if container.Name == "aws-eks-nodeagent" && slices.Contains(container.Args, "--enable-network-policy=true") {
			state.agent = true
		}
		for _, env := range container.Env {
			if container.Name == "aws-node" && env.Name == "ENABLE_POD_ENI" && env.Value == "true" {
				state.podENI = true
			}
		}
	}
	if len(strings.TrimSpace(string(configMap))) == 0 {
		return state, nil
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(configMap, &cm); err != nil {
		return vpcCNI{}, fmt.Errorf("decode the amazon-vpc-cni ConfigMap: %w", err)
	}
	state.controller = cm.Data["enable-network-policy-controller"] == "true"
	return state, nil
}

// cniEnforcement fails a cluster whose network plugin ignores NetworkPolicy:
// the release policies would have no effect and repository-controlled code in
// the sandbox Jobs would reach the database and the platform services. names
// are the pod and container names of the cluster; daemonSet and configMap the
// aws-node DaemonSet and amazon-vpc-cni ConfigMap, empty when absent.
func cniEnforcement(names []string, daemonSet, configMap []byte, values *chartValues) checkResult {
	if name := runningPlugin(names, enforcingCNIs); name != "" {
		return checkResult{check: cniCheck, status: statusPass, detail: name + " enforces NetworkPolicy"}
	}
	vpc, err := vpcCNIOf(daemonSet, configMap)
	if err != nil {
		return checkResult{check: cniCheck, status: statusFail, detail: err.Error()}
	}
	if vpc.installed {
		if vpc.agent && vpc.controller {
			return vpcCNISandboxes(vpc, values)
		}
		return checkResult{check: cniCheck, status: statusFail,
			detail: "the Amazon VPC CNI runs with network policy off, so the release policies have no effect and sandbox Jobs are not isolated",
			fix:    `set enableNetworkPolicy to "true" in the configuration of the vpc-cni add-on, or install Calico or Cilium`}
	}
	if name := runningPlugin(names, nonEnforcingCNIs); name != "" {
		return checkResult{check: cniCheck, status: statusFail,
			detail: name + " does not enforce NetworkPolicy, so the release policies have no effect and sandbox Jobs are not isolated",
			fix:    "use a network plugin that enforces NetworkPolicy, such as Calico or Cilium"}
	}
	unknown := checkResult{check: cniCheck, status: statusWarn,
		detail: "no known network plugin found; no sandbox guest starts until its isolation probe proves that NetworkPolicy is enforced"}
	if values.Platform == "eks" && len(values.Advanced.Jobs.Sandbox.SecurityGroupIDs) == 0 {
		unknown.fix = sandboxIsolationFix
	}
	return unknown
}

// vpcCNISandboxes judges the Amazon VPC CNI with network policy on. It applies
// the policies to Pod addresses only, so without a security group of its own a
// sandbox reaches the Kubernetes API and the nodes, and the release then
// refuses to start every sandbox.
func vpcCNISandboxes(vpc vpcCNI, values *chartValues) checkResult {
	result := checkResult{check: cniCheck}
	switch {
	case len(values.Advanced.Jobs.Sandbox.SecurityGroupIDs) > 0 && vpc.podENI:
		result.status = statusPass
		result.detail = "the Amazon VPC CNI enforces NetworkPolicy (enableNetworkPolicy), and the sandboxes have security groups of their own"
	case len(values.Advanced.Jobs.Sandbox.SecurityGroupIDs) > 0:
		result.status = statusFail
		result.detail = "advanced.jobs.sandbox.securityGroupIds has no effect, because the Amazon VPC CNI runs with security groups for Pods off; the release refuses to start a sandbox"
		result.fix = podENIFix
	case values.Advanced.NetworkPolicy.CoversNodeAddresses:
		result.status = statusFail
		result.detail = "the Amazon VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane, and advanced.networkPolicy.coversNodeAddresses counts only with Calico or Cilium as the network policy engine, which this cluster does not run; the release refuses to start every sandbox"
		result.fix = sandboxIsolationFix
	default:
		result.status = statusFail
		result.detail = "the Amazon VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane, so the release refuses to start every sandbox and no dependency scan finishes"
		result.fix = sandboxIsolationFix
	}
	return result
}

type kubernetesAPIService struct {
	Spec struct {
		ClusterIP  string   `json:"clusterIP"`
		ClusterIPs []string `json:"clusterIPs"`
	} `json:"spec"`
}

func checkKubeAPIEgress(ctx context.Context, k *kube, values *chartValues, r *report) {
	check := "kubernetes api egress"
	cidrs := values.Advanced.NetworkPolicy.KubeAPICIDRs
	if len(cidrs) == 0 {
		r.warn(check, "released charts require advanced.networkPolicy.kubeAPICIDRs for the Kubernetes Service and API endpoints")
		return
	}
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			r.add(checkResult{check: check, status: statusFail, detail: "invalid API address range " + cidr,
				fix: "set explicit Service and endpoint ranges with a nonzero prefix in advanced.networkPolicy.kubeAPICIDRs"})
			return
		}
	}

	addresses, err := kubeAPIAddresses(ctx, k)
	if err != nil {
		r.warn(check, fmt.Sprintf("could not read the addresses of the Kubernetes API to check advanced.networkPolicy.kubeAPICIDRs: %v", err))
		return
	}
	if missing := uncoveredKubeAPICIDRs(cidrs, addresses); len(missing) > 0 {
		r.add(checkResult{check: check, status: statusFail, detail: "API Service or endpoint addresses outside the allowed ranges: " + strings.Join(missing, ", "),
			fix: "include the API Service and endpoint ranges in advanced.networkPolicy.kubeAPICIDRs so the policy covers destinations before and after address translation"})
		return
	}
	r.pass(check, "API Service and endpoint addresses are covered by "+strings.Join(cidrs, ", "))
}

// kubeAPIAddresses returns the ClusterIPs of the kubernetes Service and the
// endpoint addresses of its EndpointSlices: the addresses of the
// Kubernetes API before and after Service translation.
func kubeAPIAddresses(ctx context.Context, k *kube) ([]string, error) {
	defaultNamespace := k.in("default")
	var service kubernetesAPIService
	if err := defaultNamespace.getJSON(ctx, &service, "service", "kubernetes"); err != nil {
		return nil, fmt.Errorf("read the kubernetes Service: %w", err)
	}
	var endpointSlices struct {
		Items []struct {
			Endpoints []struct {
				Addresses []string `json:"addresses"`
			} `json:"endpoints"`
		} `json:"items"`
	}
	if err := defaultNamespace.getJSON(ctx, &endpointSlices, "endpointslices", "--selector", "kubernetes.io/service-name=kubernetes"); err != nil {
		return nil, fmt.Errorf("read the EndpointSlices of the kubernetes Service: %w", err)
	}

	addresses := append(slices.Clone(service.Spec.ClusterIPs), service.Spec.ClusterIP)
	for _, slice := range endpointSlices.Items {
		for _, endpoint := range slice.Endpoints {
			addresses = append(addresses, endpoint.Addresses...)
		}
	}
	return addresses, nil
}

// detectKubeAPICIDRs returns the Kubernetes API addresses of the cluster as
// host CIDRs (/32 or /128), for --kube-api-cidrs.
func detectKubeAPICIDRs(ctx context.Context, k *kube) (string, error) {
	addresses, err := kubeAPIAddresses(ctx, k)
	if err != nil {
		return "", err
	}
	cidrs := uncoveredKubeAPICIDRs(nil, addresses)
	if len(cidrs) == 0 {
		return "", errors.New("the kubernetes Service has no address")
	}
	return strings.Join(cidrs, ","), nil
}

// detectKubeAPI answers --kube-api-cidrs from the cluster when no flag or
// values file answered it, and prints what it found. When the detection
// fails, the question stays open.
func (a *answers) detectKubeAPI(ctx context.Context, k *kube, out io.Writer) {
	if a.kubeAPICIDRs != "" {
		return
	}
	cidrs, err := detectKubeAPICIDRs(ctx, k)
	if err != nil {
		_, _ = fmt.Fprintf(out, "Kubernetes API addresses: not detected (%v); --kube-api-cidrs answers the question\n", err)
		return
	}
	a.kubeAPICIDRs = cidrs
	_, _ = fmt.Fprintf(out, "Kubernetes API addresses: %s (detected from the kubernetes Service and its EndpointSlices; --kube-api-cidrs replaces them)\n", cidrs)
}

// detectSandboxNetwork reads the network plugins of an eks cluster, so that
// the answers refuse advanced.networkPolicy.coversNodeAddresses where the
// Amazon VPC CNI runs alone. When the cluster cannot be read, the answers
// stay as given and the preflight judges them.
func (a *answers) detectSandboxNetwork(ctx context.Context, k *kube, out io.Writer) {
	if a.platform != "" && a.platform != "eks" {
		return
	}
	network, err := readClusterNetwork(ctx, k)
	if err != nil {
		_, _ = fmt.Fprintf(out, "Network plugin: not read (%v); the preflight checks the sandbox network\n", err)
		return
	}
	a.vpcCNIAlone = network.vpcCNIAlone()
}

// detectNewInstallSandboxNetwork reads the network plugins only when the
// release does not exist yet: the chart only warns about the sandbox network
// of an upgrade.
func (a *answers) detectNewInstallSandboxNetwork(ctx context.Context, k *kube, out io.Writer) {
	if a.platform != "" && a.platform != "eks" {
		return
	}
	installed, err := k.releaseInstalled(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(out, "Release: not read (%v); the preflight checks the sandbox network\n", err)
		return
	}
	if !installed {
		a.detectSandboxNetwork(ctx, k, out)
	}
}

// completeKubeAPI adds the Kubernetes API addresses of the cluster that the
// CIDRs of the values files do not cover, such as the Service address, which
// a Terraform module does not know. It returns the complete list, or nil when
// nothing is missing or the cluster does not show the addresses.
func (a *answers) completeKubeAPI(ctx context.Context, k *kube, out io.Writer) []string {
	if !a.valuesAnswered["kube-api-cidrs"] {
		return nil
	}
	addresses, err := kubeAPIAddresses(ctx, k)
	if err != nil {
		return nil
	}
	cidrs := strings.Split(a.kubeAPICIDRs, ",")
	missing := uncoveredKubeAPICIDRs(cidrs, addresses)
	if len(missing) == 0 {
		return nil
	}

	cidrs = append(cidrs, missing...)
	a.kubeAPICIDRs = strings.Join(cidrs, ",")
	_, _ = fmt.Fprintf(out, "Kubernetes API addresses: added %s to the CIDRs of your values files\n", strings.Join(missing, ","))
	return cidrs
}

func uncoveredKubeAPICIDRs(cidrs, addresses []string) []string {
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		if prefix, err := netip.ParsePrefix(cidr); err == nil {
			prefixes = append(prefixes, prefix)
		}
	}
	var missing []string
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)
		if err != nil {
			continue
		}
		if !slices.ContainsFunc(prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(ip) }) {
			cidr := netip.PrefixFrom(ip, ip.BitLen()).String()
			if !slices.Contains(missing, cidr) {
				missing = append(missing, cidr)
			}
		}
	}
	return missing
}

func checkStorage(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !values.NeedsPersistentVolumes() {
		return
	}
	if class := values.storageClass(); class != "" {
		if exists(ctx, k, r, "advanced.storageClassName", "storageclass", class, false) {
			r.pass("storage class", class+" exists")
		} else if preset, ok := presetOf(values.Platform); ok && values.Advanced.StorageClassName == "" && preset.storageSetup != "" {
			r.results[len(r.results)-1].fix = preset.storageSetup
		}
		return
	}
	out, err := k.kubectl(ctx, "get", "storageclass", "--output=jsonpath={range .items[*]}{.metadata.name}={.metadata.annotations.storageclass\\.kubernetes\\.io/is-default-class}{\"\\n\"}{end}")
	if err != nil {
		r.fail("storage class", err.Error())
		return
	}
	for _, line := range strings.Fields(string(out)) {
		if className, isDefault := strings.CutSuffix(line, "=true"); isDefault {
			r.pass("storage class", "default "+className)
			return
		}
	}
	r.warn("storage class", "no default StorageClass; set the storageClassName of each internal dependency")
}

func checkRuntimeClasses(ctx context.Context, k *kube, values *chartValues, r *report) {
	sandboxClass, sandboxOption := values.sandboxRuntimeClass()
	classes := []struct{ option, name, kind string }{
		{sandboxOption, sandboxClass, values.Advanced.Jobs.Sandbox.RuntimeClassKind},
		{"advanced.jobs.runtimeClassName", values.Advanced.Jobs.RuntimeClassName, ""},
		{"advanced.sandbox.recipe.runtimeClassName", values.Advanced.Sandbox.Recipe.RuntimeClassName, ""},
	}
	for _, class := range classes {
		if class.name == "" {
			continue
		}
		handler, err := k.kubectl(ctx, "get", "runtimeclass", class.name, "--ignore-not-found", "--output=jsonpath={.handler}")
		switch {
		case err != nil:
			r.fail(class.option, err.Error())
		case len(handler) == 0:
			fix := missingObjectFix(class.option, "runtimeclass", class.name, "")
			if preset, ok := presetOf(values.Platform); ok && class.name == sandboxClass {
				fix = preset.sandboxSetup
			}
			r.add(checkResult{check: class.option, status: statusFail, detail: "RuntimeClass " + class.name + " does not exist", fix: fix})
		default:
			r.add(runtimeClassHandlerResult(class.option, class.name, class.kind, string(handler)))
		}
	}
	if values.Advanced.Sandbox.Recipe.RuntimeClassName == "" {
		r.add(recipeRuntimeResult(values.Platform))
	}
}

// checkPlatformIdentity checks the cloud identity values against the platform.
func checkPlatformIdentity(values *chartValues, r *report) {
	for _, result := range identityResults(values) {
		r.add(result)
	}
}

// checkLoadBalancers checks the scope of each Service of type LoadBalancer of
// the release against the internal annotations of the platform.
func checkLoadBalancers(ctx context.Context, k *kube, values *chartValues, r *report) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
			Spec struct {
				Type string `json:"type"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := k.getJSON(ctx, &list, "service", "--selector", releaseSelector(k.release)); err != nil {
		r.fail("load balancers", err.Error())
		return
	}
	var services []releaseLoadBalancer
	for _, item := range list.Items {
		if item.Spec.Type == "LoadBalancer" {
			services = append(services, releaseLoadBalancer{name: item.Metadata.Name, annotations: item.Metadata.Annotations})
		}
	}
	for _, result := range loadBalancerResults(values.Platform, services) {
		r.add(result)
	}
}

func checkIngress(ctx context.Context, k *kube, values *chartValues, r *report) {
	if class := values.ingressClass(); values.Ingress.Mode == "ingress" && class != "" && exists(ctx, k, r, "ingress.className", "ingressclass", class, false) {
		r.pass("ingress.className", "IngressClass "+class+" exists")
	}
	if issuer := values.TLS.CertManagerIssuer; values.routed() && values.TLS.Mode == "certManager" {
		if issuer == "" {
			r.fail("tls.certManagerIssuer", "empty with tls.mode certManager; name the ClusterIssuer, or set tls.mode secret or upstream")
		} else if exists(ctx, k, r, "tls.certManagerIssuer", "clusterissuer.cert-manager.io", issuer, false) {
			r.pass("tls.certManagerIssuer", "ClusterIssuer "+issuer+" exists")
		}
	}
	option := "advanced.publicURL"
	if values.routed() {
		option = "domain"
	}
	portForward := values.Advanced.Install.TestInstall && !values.routed()
	if !browserOrigin(values.appURL(), portForward) {
		r.fail(option, "set a browser-facing HTTPS origin for the web app. Only an unrouted test install can use localhost")
	}
}

func browserOrigin(origin string, portForward bool) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") {
		return false
	}

	if loopbackHost(parsed.Hostname()) {
		return portForward && (parsed.Scheme == "http" || parsed.Scheme == "https")
	}
	return parsed.Scheme == "https"
}

func loopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || net.ParseIP(host).IsLoopback()
}

// checkReferences checks that every Secret and ConfigMap the values name
// exists in the release namespace.
func checkReferences(ctx context.Context, k *kube, values *chartValues, r *report) {
	secrets := values.referencedSecrets()
	for _, option := range sortedKeys(secrets) {
		secret := secrets[option]
		if secret == "" {
			if required(option, values) {
				r.add(checkResult{check: option, status: statusFail, detail: "empty; the install needs this Secret",
					fix: "make the Secret in namespace " + k.namespace + " and set " + option + " to its name in a values file"})
			}
			continue
		}
		if exists(ctx, k, r, option, "secret", secret, true) {
			r.pass(option, "Secret "+secret+" exists")
		}
	}
	if values.AI.Enabled {
		for i, provider := range values.AI.Providers {
			if ref := provider.Auth.APIKeySecret; ref.Name != "" && ref.Key != "" {
				checkSecretKey(ctx, k, r, fmt.Sprintf("ai.providers[%d].auth.apiKeySecret", i), ref)
			}
		}
	}
	for _, ref := range append(sourceSecretKeys(values), values.mountedSecretKeys()...) {
		checkSecretKey(ctx, k, r, ref.option, ref.secretRef)
	}
	configMaps := values.referencedConfigMaps()
	for _, option := range sortedKeys(configMaps) {
		if configMap := configMaps[option]; configMap != "" && exists(ctx, k, r, option, "configmap", configMap, true) {
			r.pass(option, "ConfigMap "+configMap+" exists")
		}
	}
}

// required reports whether an empty Secret option breaks the install. The test
// profile gets its credentials from the mocks.
func required(option string, values *chartValues) bool {
	if values.Advanced.Install.TestInstall {
		return false
	}
	switch option {
	case "postgresql.external.existingSecret":
		auth := values.PostgreSQL.External.Auth
		return auth == "" || auth == "password"
	case "github.existingSecret", "objectStore.external.accessKey.existingSecret", "tls.secretName":
		return true
	}
	return false
}

// checkSecretKey checks that the Secret of ref has its key. A missing Secret
// is reported by the check of the option that names it.
func checkSecretKey(ctx context.Context, k *kube, r *report, option string, ref secretRef) {
	var secret struct {
		Data map[string]string `json:"data"`
	}
	out, err := k.kubectlIn(ctx, "get", "secret", ref.Name, "--ignore-not-found", "--output=json")
	if err != nil || len(strings.TrimSpace(string(out))) == 0 {
		return
	}
	if err := json.Unmarshal(out, &secret); err != nil {
		r.fail(option, "decode Secret "+ref.Name+": "+err.Error())
		return
	}
	if secret.Data[ref.Key] == "" {
		r.fail(option, fmt.Sprintf("Secret %s has no key %s", ref.Name, ref.Key))
	}
}

func checkIdentity(values *chartValues, r *report) {
	if values.Advanced.Install.TestInstall {
		return
	}
	if values.Admin.Email == "" && len(values.Identity.RoleMapping) == 0 {
		r.fail("admin.email", "empty and identity.roleMapping is empty: nobody can sign in as admin")
	}
	if values.GitHub.Enabled && values.Advanced.Tenant.Provider == "GitHub" && values.GitHub.OwnerID == "" {
		r.fail("github.ownerId", "empty: the install has no tenant")
	}
	if values.Identity.Mode == "oidc" && values.Identity.IssuerURL == "" {
		r.fail("identity.issuerURL", "empty with identity.mode oidc")
	}
	if values.Identity.Mode == "dex" && len(values.Identity.Dex.Connectors) == 0 {
		r.fail("identity.dex.connectors", "empty with identity.mode dex: nobody can sign in")
	}
}

func checkAI(values *chartValues, r *report) {
	p := values.InstallProfile()
	if p.UsesNullifyGateway() {
		switch {
		case !values.AI.Enabled:
			r.fail("ai.enabled", "enable AI to use the Nullify gateway")
		case !p.UsesCloudBilling():
			r.fail("billing.mode", "the Nullify gateway requires local or remote billing")
		case len(values.AI.Providers) > 0:
			r.fail("ai.providers", "remove provider entries when ai.mode is nullifyGateway")
		default:
			r.pass("ai providers", "Nullify gateway")
		}
		return
	}

	if !values.AI.Enabled {
		return
	}
	if len(values.AI.Providers) == 0 {
		r.fail("ai.providers", "empty with ai.enabled: list at least one provider, or set ai.enabled false")
		return
	}
	r.pass("ai providers", strings.Join(values.aiProviderTypes(), ", "))
}

// exists reports whether the object exists. A missing object is a failure of
// the option that names it.
func exists(ctx context.Context, k *kube, r *report, option, kind, objectName string, namespaced bool) bool {
	args := []string{"get", kind, objectName, "--ignore-not-found", "--output=name"}
	if namespaced {
		args = append(args, "--namespace", k.namespace)
	}
	out, err := k.kubectl(ctx, args...)
	if err != nil {
		result := checkResult{check: option, status: statusFail, detail: err.Error()}
		if strings.Contains(err.Error(), "doesn't have a resource type") {
			result.detail = fmt.Sprintf("the cluster does not know the kind %s", kind)
			result.fix = missingObjectFix(option, kind, objectName, k.namespace)
		}
		r.add(result)
		return false
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		r.add(checkResult{check: option, status: statusFail, detail: fmt.Sprintf("%s %s does not exist", kind, objectName), fix: missingObjectFix(option, kind, objectName, k.namespace)})
		return false
	}
	return true
}

// secretKeyHints are the keys of the Secrets that the operator makes, by the
// option that names the Secret.
var secretKeyHints = map[string]string{
	"github.existingSecret":                       "private-key=<app.pem> --from-file=webhook-secret=<file with the webhook secret> --from-file=client-secret=<file with the client secret>",
	"advanced.scm.gitlab.existingSecret":          "token=<file with the group or personal access token> --from-file=webhook-secret=<file with a secret you choose>",
	"advanced.integrations.gitlab.existingSecret": "client-secret=<file with the secret of the OAuth application>",
	"identity.dex.connectorSecret":                "<CONNECTOR_SECRET_NAME>=<file with the client secret of the sign-in application>",
}

// missingObjectFix names the command or value that makes a missing object.
func missingObjectFix(option, kind, objectName, namespace string) string {
	switch kind {
	case "secret":
		if option == "license.existingSecret" {
			return "nullify selfhosted license install <license.json> --apply makes it from the licence file of this install"
		}
		keys := firstNonEmpty(secretKeyHints[option], "<key>=<file with the value> (the keys: README, Secrets)")
		return fmt.Sprintf("kubectl --namespace %s create secret generic %s --from-file=%s (a file keeps the value out of the shell history; remove it after); nullify selfhosted secrets init makes only the Secrets that Nullify owns", namespace, objectName, keys)
	case "configmap":
		return fmt.Sprintf("kubectl --namespace %s create configmap %s --from-file=ca.crt=<ca.pem> for a CA bundle", namespace, objectName)
	case "clusterissuer.cert-manager.io":
		return "install cert-manager and create the ClusterIssuer, or set tls.mode to secret or upstream"
	case "ingressclass":
		return "kubectl get ingressclass lists the classes; install the ingress controller, or set ingress.className"
	case "runtimeclass":
		return "kubectl get runtimeclass lists the classes; install the sandbox runtime on the nodes and create the RuntimeClass (sizing.md, Sandbox node pools)"
	}
	return ""
}

// health checks the installed release.
func health(ctx context.Context, k *kube, values *chartValues, r *report) {
	if !checkRelease(ctx, k, r) {
		return
	}
	k = k.withJobs(values)
	checkMaintenance(ctx, k, r)
	checkWorkloads(ctx, k, values.managedPullRegistry(), r)
	checkCronJobs(ctx, k, time.Now(), r)
	checkPullCredentials(ctx, k, values, time.Now(), r)
	checkExpectedWorkloads(ctx, k, values, r)
	checkObjectStoreUsers(ctx, k, values, r)
	checkLicenseSync(ctx, k, values, r)
	checkMigrations(ctx, k, values.facts.MigrationKey, r)
	checkBackfill(ctx, k, r)
	checkClientSecret(ctx, k, http.DefaultClient, values, r)
	checkAdmissionPolicies(ctx, k, r)
	checkPostgresCluster(ctx, k, values, r)
	if exists(ctx, k, r, "wrapping key", "secret", values.facts.KeySecret, true) {
		r.pass("wrapping key", "Secret "+values.facts.KeySecret+" exists")
	}
}

// releaseMetadata is what helm get metadata reports of the installed
// revision. helm status does not report the chart.
type releaseMetadata struct {
	Chart      string `json:"chart"`
	Version    string `json:"version"`
	AppVersion string `json:"appVersion"`
	Revision   int    `json:"revision"`
	Status     string `json:"status"`
}

// readReleaseMetadata reads the metadata of the installed revision.
func readReleaseMetadata(ctx context.Context, k *kube) (releaseMetadata, error) {
	out, err := k.helm(ctx, "get", "metadata", k.release, "--output", "json")
	if err != nil {
		return releaseMetadata{}, unreachable(err)
	}
	var metadata releaseMetadata
	if err := json.Unmarshal(out, &metadata); err != nil {
		return releaseMetadata{}, fmt.Errorf("decode helm get metadata: %w", err)
	}
	return metadata, nil
}

const migrationWarning = "Migrations are forward only. Roll back only to a chart that supports the current database schema."

func recoveryTarget(k *kube) string {
	target := fmt.Sprintf("release %q in namespace %q on context %q", k.release, k.namespace, k.context)
	if k.kubeconfig != "" {
		target += fmt.Sprintf(" with kubeconfig %q", k.kubeconfig)
	}
	return target
}

func releaseFix(status string, k *kube) string {
	var action string
	switch status {
	case "failed":
		action = "Review the Helm history and migration Job logs"
	case "pending-install", "pending-upgrade", "pending-rollback":
		action = "Wait for any active Helm operation to finish. If interrupted, run nullify selfhosted maintenance status: it names the command that continues or ends the operation. Review the Helm history and migration Job logs"
	default:
		return ""
	}
	return fmt.Sprintf("%s for %s. %s", action, recoveryTarget(k), migrationWarning)
}

func checkRelease(ctx context.Context, k *kube, r *report) bool {
	metadata, err := readReleaseMetadata(ctx, k)
	if err != nil {
		result := checkResult{check: "release", status: statusFail, detail: err.Error()}
		if strings.Contains(err.Error(), "release: not found") {
			result.detail = fmt.Sprintf("release %s is not installed in namespace %s", k.release, k.namespace)
			result.fix = "nullify selfhosted install, or pass the --namespace, --release and --kube-context of the install"
		}
		r.add(result)
		return false
	}
	detail := fmt.Sprintf("revision %d, chart %s, app %s, %s", metadata.Revision, metadata.Version, metadata.AppVersion, metadata.Status)
	if metadata.Status != "deployed" {
		r.add(checkResult{check: "release", status: statusFail, detail: detail, fix: releaseFix(metadata.Status, k)})
		return true
	}
	r.pass("release", detail)
	return true
}

type workloadList struct {
	Items []struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			Replicas *int `json:"replicas"`
		} `json:"spec"`
		Status struct {
			ReadyReplicas int `json:"readyReplicas"`
		} `json:"status"`
	} `json:"items"`
}

func checkWorkloads(ctx context.Context, k *kube, managedPullRegistry string, r *report) {
	var workloads workloadList
	if err := k.getRelease(ctx, &workloads, "deployment,statefulset"); err != nil {
		r.fail("workloads", err.Error())
		return
	}
	var notReady []string
	vulnDatabase := ""
	for _, item := range workloads.Items {
		want := 1
		if item.Spec.Replicas != nil {
			want = *item.Spec.Replicas
		}
		if item.Status.ReadyReplicas >= want {
			continue
		}
		if item.Kind == "Deployment" && item.Metadata.Name == name(k.release, vulnDatabaseComponent) {
			vulnDatabase = fmt.Sprintf("deployment/%s %d/%d", item.Metadata.Name, item.Status.ReadyReplicas, want)
			continue
		}
		notReady = append(notReady, fmt.Sprintf("%s/%s %d/%d", strings.ToLower(item.Kind), item.Metadata.Name, item.Status.ReadyReplicas, want))
	}
	importing := ""
	if vulnDatabase != "" {
		progress, ok := releaseVulnDataHold(ctx, k)
		if ok {
			importing = progress
		} else {
			notReady = append(notReady, vulnDatabase)
		}
	}
	if len(notReady) > 0 {
		result := checkResult{check: "workloads", status: statusFail, detail: "not ready: " + strings.Join(notReady, ", "), fix: "nullify selfhosted health says why; nullify selfhosted status shows each Pod"}
		if pods, err := releasePods(ctx, k); err == nil {
			if why := podStartupResult(pods, time.Now(), managedPullRegistry); why.status == statusFail {
				result.detail += "; " + why.detail
				result.fix = why.fix
			}
		}
		r.add(result)
		return
	}
	if importing != "" {
		r.add(checkResult{check: "workloads", status: statusWarn,
			detail: fmt.Sprintf("%s is ready when the first vulnerability data import ends (%s); the other %d are ready", vulnDatabase, importing, len(workloads.Items)-1),
			fix:    vulnDataWaitNote})
		return
	}
	r.pass("workloads", fmt.Sprintf("%d ready", len(workloads.Items)))
}

// migrationKeyLabel labels the migration Job of the release (templates/migrations.yaml).
const migrationKeyLabel = "nullify.io/migration-key"

// checkMigrations checks the migration Job of the installed chart, whatever
// its name: a hook or a release Job.
func checkMigrations(ctx context.Context, k *kube, key string, r *report) {
	var jobs jobList
	if err := k.getJSON(ctx, &jobs, "jobs", "--selector", releaseSelector(k.release)+","+migrationKeyLabel+"="+key); err != nil {
		r.fail("migrations", err.Error())
		return
	}
	if len(jobs.Items) == 0 {
		r.warn("migrations", "no migration Job of key "+key+" (advanced.migrations.enabled false, or the Job expired)")
		return
	}
	for _, job := range jobs.Items {
		if job.Status.Succeeded == 0 {
			r.fail("migrations", fmt.Sprintf("Job %s has not completed (%d failed pods). Check its logs for %s", job.Metadata.Name, job.Status.Failed, recoveryTarget(k)))
			return
		}
		r.pass("migrations", "Job "+job.Metadata.Name+" complete")
	}
}

// probeDependencies checks from a toolbox Pod that the release reaches its
// dependencies over TCP, and that PostgreSQL accepts the owner role.
func probeDependencies(ctx context.Context, k *kube, values *chartValues, r *report) {
	box, err := startOperatorToolbox(ctx, k, values)
	if err != nil {
		r.fail("toolbox Pod", err.Error())
		probeInstalledIssuer(ctx, k, values, r)
		return
	}
	defer box.stop(ctx)

	probeKubeAPI(ctx, k, box, values, r)
	if out, err := box.output(ctx, "pg_isready", "--timeout=10"); err != nil {
		r.fail("postgresql", strings.TrimSpace(string(out))+" "+err.Error())
	} else if err := box.psql(ctx, nil, io.Discard, "-XAtqc", "SELECT 1"); err != nil {
		r.fail("postgresql", "the owner role cannot connect: "+err.Error())
	} else {
		r.pass("postgresql", values.facts.PostgresHost+" accepts the owner role")
		checkTokenExpiry(ctx, box, values.tenantID(), r)
	}

	probeInstalledIssuer(ctx, k, values, r)
	for _, target := range dependencyTargets(values, k.catalog()) {
		host, port, err := hostPort(target.address)
		if err != nil {
			r.fail(target.check, err.Error())
			continue
		}
		_, err = box.dial(ctx, host, port)
		if errors.Is(err, ErrConnectionLost) {
			r.add(dialNotTested(target.check, net.JoinHostPort(host, port), err))
			continue
		}
		if err != nil {
			detail := fmt.Sprintf("no TCP connection to %s:%s from the release namespace (NetworkPolicy egress or firewall)", host, port)
			if values.Advanced.Proxy.HTTPSProxy != "" {
				r.warn(target.check, detail+"; with proxy.httpsProxy set, the release may reach it only through the proxy")
				continue
			}
			r.fail(target.check, detail)
			continue
		}
		r.pass(target.check, fmt.Sprintf("TCP %s:%s reachable", host, port))
	}
}

func probeKubeAPI(ctx context.Context, k *kube, box *toolbox, values *chartValues, r *report) {
	if !values.Advanced.NetworkPolicy.Enabled || len(values.Advanced.NetworkPolicy.KubeAPICIDRs) == 0 {
		return
	}
	const check = "kubernetes api reachability"
	type selectorExpression struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	}
	var policy struct {
		Spec struct {
			PodSelector struct {
				MatchExpressions []selectorExpression `json:"matchExpressions"`
			} `json:"podSelector"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &policy, "networkpolicy", name(k.release, "kube-api")); err != nil {
		r.warn(check, "could not read the Kubernetes API egress policy for the toolbox Pod")
		return
	}
	if !slices.ContainsFunc(policy.Spec.PodSelector.MatchExpressions, func(expr selectorExpression) bool {
		return expr.Key == "app.kubernetes.io/component" && expr.Operator == "In" && slices.Contains(expr.Values, "toolbox")
	}) {
		r.warn(check, "the installed policy does not cover the toolbox Pod; upgrade the chart to probe this path")
		return
	}
	var service kubernetesAPIService
	if err := k.in("default").getJSON(ctx, &service, "service", "kubernetes"); err != nil || service.Spec.ClusterIP == "" {
		r.warn(check, "could not read the Kubernetes API Service IP")
		return
	}
	ip := service.Spec.ClusterIP
	_, err := box.dial(ctx, ip, "443")
	if errors.Is(err, ErrConnectionLost) {
		r.add(dialNotTested(check, net.JoinHostPort(ip, "443"), err))
		return
	}
	if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: "no TCP connection to " + net.JoinHostPort(ip, "443") + " from the toolbox Pod",
			fix: "check advanced.networkPolicy.kubeAPICIDRs against the Service IP and the control plane endpoint addresses"})
		return
	}
	r.pass(check, "TCP "+net.JoinHostPort(ip, "443")+" reachable")
}

type dependencyTarget struct {
	check   string
	address string
}

func dependencyTargets(values *chartValues, catalog *Catalog) []dependencyTarget {
	a := values.Advanced
	targets := []dependencyTarget{{"object store", values.facts.Blob.Endpoint}}
	if a.Temporal.Mode == "external" {
		targets = append(targets, dependencyTarget{"temporal", a.Temporal.External.Address})
	}
	if a.Email.Mode == "smtp" && a.Email.SMTP.Host != "" {
		targets = append(targets, dependencyTarget{"smtp", net.JoinHostPort(a.Email.SMTP.Host, string(a.Email.SMTP.Port))})
	}
	if values.Observability.Mode == "otlp" {
		targets = append(targets, dependencyTarget{"otlp endpoint", values.Observability.OTLP.Endpoint})
	}
	if values.AI.Enabled {
		for _, provider := range values.AI.Providers {
			if endpoint := providerEndpoint(provider, catalog); endpoint != "" {
				targets = append(targets, dependencyTarget{"ai provider " + provider.Type, endpoint})
			}
		}
	}
	for _, endpoint := range scmEndpoints(values) {
		targets = append(targets, dependencyTarget{endpoint.option, endpoint.baseURL})
	}
	return targets
}

// providerEndpoint is the URL that an AI provider calls: its baseURL, else the
// public endpoint of its type. It is empty when the type has no fixed one.
func providerEndpoint(provider aiProvider, catalog *Catalog) string {
	if provider.BaseURL != "" {
		return provider.BaseURL
	}
	if endpoint := catalog.ProviderBaseURLs[provider.Type]; endpoint != "" {
		return endpoint
	}
	switch provider.Type {
	case "bedrock":
		if provider.Region != "" {
			return "https://bedrock-runtime." + provider.Region + ".amazonaws.com"
		}
	case "vertex", "vertex-gemini":
		if provider.Region == "global" {
			return "https://aiplatform.googleapis.com"
		}
		if provider.Region != "" {
			return "https://" + provider.Region + "-aiplatform.googleapis.com"
		}
	}
	return ""
}

// hostPort returns the host and port of a URL or a host:port address.
func hostPort(address string) (string, string, error) {
	if strings.Contains(address, "://") {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Hostname() == "" {
			return "", "", fmt.Errorf("%w: %q is not a URL", ErrInvalidOption, address)
		}
		port := parsed.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[parsed.Scheme]
		}
		return parsed.Hostname(), port, nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", "", fmt.Errorf("%w: %q is not host:port", ErrInvalidOption, address)
	}
	return host, port, nil
}

func releaseSelector(release string) string {
	return "app.kubernetes.io/instance=" + release
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
