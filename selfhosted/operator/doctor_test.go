package operator

import (
	"cmp"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSecretPlanProblems(t *testing.T) {
	const key = "0123456789abcdefABCDEF0123456789"
	plan := secretPlan{name: "acme-generated", groups: []keyGroup{
		randomKey(guestKey, 48, alphanumeric),
		randomKey("task-token-key", 48, alphanumeric),
	}}
	guestKeyProblem := "the " + guestKey + " key must be 32 or more ASCII letters and digits: rotate it"
	tests := []struct {
		name string
		data map[string][]byte
		want []string
	}{
		{name: "letters and digits", data: map[string][]byte{guestKey: []byte(key), "task-token-key": []byte("t")}},
		{name: "a final newline", data: map[string][]byte{guestKey: []byte(key + "\n"), "task-token-key": []byte("t")}},
		{name: "two final newlines", data: map[string][]byte{guestKey: []byte(key + "\n\n"), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "a leading newline", data: map[string][]byte{guestKey: []byte("\n" + key), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "31 characters", data: map[string][]byte{guestKey: []byte(key[1:]), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "punctuation", data: map[string][]byte{guestKey: []byte(key + "-"), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "a second line", data: map[string][]byte{guestKey: []byte(key + "\n" + key), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "a letter outside ASCII", data: map[string][]byte{guestKey: []byte(key + "é"), "task-token-key": []byte("t")}, want: []string{guestKeyProblem}},
		{name: "a missing key", data: map[string][]byte{guestKey: []byte(key)}, want: []string{"no key task-token-key"}},
		{name: "an empty Secret", data: map[string][]byte{}, want: []string{"no key " + guestKey, "no key task-token-key"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := plan.problems(tt.data)
			require.Equal(t, tt.want, got)
			require.NotContains(t, strings.Join(got, " "), key)
		})
	}
}

func TestCheckPlatform(t *testing.T) {
	tests := []struct {
		platform string
		want     checkResult
	}{
		{platform: "eks", want: checkResult{check: "platform", status: statusPass, detail: "eks"}},
		{platform: "onprem", want: checkResult{check: "platform", status: statusPass, detail: "onprem"}},
		{platform: "openshift", want: checkResult{check: "platform", status: statusPass, detail: "openshift"}},
		{platform: "", want: checkResult{check: "platform", status: statusFail, detail: `"" is not one of eks, gke, aks, oke, iks, ack, openshift, onprem`, fix: "set platform in the values file"}},
		{platform: "rancher", want: checkResult{check: "platform", status: statusFail, detail: `"rancher" is not one of eks, gke, aks, oke, iks, ack, openshift, onprem`, fix: "set platform in the values file"}},
	}
	for _, tt := range tests {
		t.Run(tt.platform, func(t *testing.T) {
			values := &chartValues{Platform: tt.platform}
			r := &report{table: true}

			checkPlatform(values, r)
			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

func TestServicesAt(t *testing.T) {
	const services = `{"items":[
		{"metadata":{"name":"kube-dns","namespace":"kube-system"},"spec":{"clusterIP":"10.96.0.10"}},
		{"metadata":{"name":"acme-sandbox-dns","namespace":"acme-sandbox","labels":{"app.kubernetes.io/instance":"acme","app.kubernetes.io/component":"sandbox-dns"}},"spec":{"clusterIP":"10.96.0.53"}},
		{"metadata":{"name":"other-sandbox-dns","namespace":"other-sandbox","labels":{"app.kubernetes.io/instance":"other","app.kubernetes.io/component":"sandbox-dns"}},"spec":{"clusterIP":"10.96.0.54"}}]}`
	tests := []struct {
		address string
		want    []string
	}{
		{address: "10.96.0.53"},
		{address: "10.96.0.10", want: []string{"kube-system/kube-dns"}},
		{address: "10.96.0.54", want: []string{"other-sandbox/other-sandbox-dns"}},
		{address: "10.96.0.99"},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			require.Equal(t, tt.want, servicesAt(decodeJSON[serviceList](t, services), tt.address, "acme"))
		})
	}
}

func TestCheckWebhooks(t *testing.T) {
	tests := []struct {
		webhooks string
		want     checkResult
	}{
		{webhooks: "direct", want: checkResult{check: "webhooks", status: statusPass, detail: "direct: the git servers send events to https://acme.example/api/core/github/webhook"}},
		{webhooks: "relay", want: checkResult{check: "webhooks", status: statusPass, detail: "relay: the install reads the GitHub deliveries and the changes of each relay connection; the rows github webhook and github webhook deliveries check the App"}},
		{webhooks: "poll", want: checkResult{check: "webhooks", status: statusFail, detail: `"poll" is not direct or relay`, fix: "set webhooks in the values file"}},
	}
	for _, tt := range tests {
		t.Run(tt.webhooks, func(t *testing.T) {
			values := &chartValues{Webhooks: tt.webhooks}
			values.facts.PublicURL = map[string]string{"ui": "https://acme.example"}
			r := &report{table: true}

			checkWebhooks(values, r)
			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

func TestCheckWebhooksNamesThePublicWebhookHost(t *testing.T) {
	values := &chartValues{Webhooks: "direct"}
	values.Exposure.Webhooks.Host = "hooks.acme.example"
	values.facts.PublicURL = map[string]string{"ui": "https://acme.example"}
	r := &report{table: true}

	checkWebhooks(values, r)

	require.Equal(t, "direct: the git servers send events to https://hooks.acme.example/api/core/github/webhook", r.results[0].detail)
}

// awsNode is the aws-node DaemonSet of the vpc-cni add-on, trimmed to its
// containers. The aws-eks-nodeagent container runs whether network policy is
// on or off. podENI is ENABLE_POD_ENI, which security groups for Pods need.
func awsNode(networkPolicy, podENI string) string {
	return `{"kind":"DaemonSet","metadata":{"name":"aws-node","namespace":"kube-system"},"spec":{"template":{"spec":{"containers":[
		{"name":"aws-node","image":"602401143452.dkr.ecr.us-west-2.amazonaws.com/amazon-k8s-cni:v1.19.2-eksbuild.1",
		 "env":[{"name":"ENABLE_POD_ENI","value":"` + podENI + `"}]},
		{"name":"aws-eks-nodeagent","image":"602401143452.dkr.ecr.us-west-2.amazonaws.com/amazon/aws-network-policy-agent:v1.1.6-eksbuild.1",
		 "args":["--enable-ipv6=false","--enable-network-policy=` + networkPolicy + `","--enable-cloudwatch-logs=false","--enable-policy-event-logs=false","--metrics-bind-addr=:8162","--health-probe-bind-addr=:8163"]}]}}}}`
}

func vpcCNIConfigMap(controller string) string {
	return `{"kind":"ConfigMap","metadata":{"name":"amazon-vpc-cni","namespace":"kube-system"},"data":{"enable-network-policy-controller":"` + controller + `","enable-windows-ipam":"false","warm-ip-target":"1"}}`
}

func TestCNIEnforcement(t *testing.T) {
	eksPods := []string{"aws-node-7xk2p", "aws-node", "aws-eks-nodeagent", "coredns-5d78c9869d-abcde", "coredns", "kube-proxy-q8z4n", "kube-proxy"}
	vpcOff := checkResult{check: cniCheck, status: statusFail,
		detail: "the Amazon VPC CNI runs with network policy off, so the release policies have no effect and sandbox Jobs are not isolated",
		fix:    `set enableNetworkPolicy to "true" in the configuration of the vpc-cni add-on, or install Calico or Cilium`}
	const (
		eks    = `{"platform":"eks"}`
		groups = `{"platform":"eks","advanced":{"jobs":{"sandbox":{"securityGroupIds":["sg-0123456789abcdef0"]}}}}`
		covers = `{"platform":"eks","advanced":{"networkPolicy":{"coversNodeAddresses":true}}}`
	)
	tests := []struct {
		name      string
		values    string
		names     []string
		daemonSet string
		configMap string
		want      checkResult
	}{
		{name: "eks with enableNetworkPolicy alone leaves the nodes and the control plane open", values: eks, names: eksPods, daemonSet: awsNode("true", "true"), configMap: vpcCNIConfigMap("true"),
			want: checkResult{check: cniCheck, status: statusFail, fix: sandboxIsolationFix, remedy: remedySandboxNetwork,
				detail: "the Amazon VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane, so the release refuses to start every sandbox and no dependency scan finishes"}},
		{name: "eks with security groups for the sandboxes", values: groups, names: eksPods, daemonSet: awsNode("true", "true"), configMap: vpcCNIConfigMap("true"),
			want: checkResult{check: cniCheck, status: statusPass, detail: "the Amazon VPC CNI enforces NetworkPolicy (enableNetworkPolicy), and the sandboxes have security groups of their own"}},
		{name: "eks with security groups that the plugin ignores", values: groups, names: eksPods, daemonSet: awsNode("true", "false"), configMap: vpcCNIConfigMap("true"),
			want: checkResult{check: cniCheck, status: statusFail, fix: `set ENABLE_POD_ENI to "true" in the configuration of the vpc-cni add-on`, remedy: remedySandboxNetwork,
				detail: "advanced.jobs.sandbox.securityGroupIds has no effect, because the Amazon VPC CNI runs with security groups for Pods off; the release refuses to start a sandbox"}},
		{name: "eks with coversNodeAddresses and the VPC CNI alone", values: covers, names: eksPods, daemonSet: awsNode("true", "false"), configMap: vpcCNIConfigMap("true"),
			want: checkResult{check: cniCheck, status: statusFail, fix: sandboxIsolationFix, remedy: remedySandboxNetwork,
				detail: "the Amazon VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane, and advanced.networkPolicy.coversNodeAddresses counts only with Calico or Cilium as the network policy engine, which this cluster does not run; the release refuses to start every sandbox"}},
		{name: "eks default: the agent runs with network policy off", names: eksPods, daemonSet: awsNode("false", "false"), configMap: vpcCNIConfigMap("false"), want: vpcOff},
		{name: "eks with the agent flag but no controller", names: eksPods, daemonSet: awsNode("true", "false"), configMap: vpcCNIConfigMap("false"), want: vpcOff},
		{name: "eks with the controller but not the agent", names: eksPods, daemonSet: awsNode("false", "false"), configMap: vpcCNIConfigMap("true"), want: vpcOff},
		{name: "eks without the ConfigMap", names: eksPods, daemonSet: awsNode("true", "false"), want: vpcOff},
		{name: "eks with calico for network policy", names: append([]string{"calico-node-4k2xv", "calico-node"}, eksPods...), daemonSet: awsNode("false", "false"), configMap: vpcCNIConfigMap("false"),
			want: checkResult{check: cniCheck, status: statusPass, detail: "calico enforces NetworkPolicy"}},
		{name: "gke dataplane v2", names: []string{"anetd-8f2kq", "cilium-agent"}, want: checkResult{check: cniCheck, status: statusPass, detail: "anetd enforces NetworkPolicy"}},
		{name: "flannel", names: []string{"kube-flannel-ds-x7d2l", "kube-flannel"}, want: checkResult{check: cniCheck, status: statusFail,
			detail: "kube-flannel does not enforce NetworkPolicy, so the release policies have no effect and sandbox Jobs are not isolated",
			fix:    "use a network plugin that enforces NetworkPolicy, such as Calico or Cilium"}},
		{name: "an unknown plugin", names: []string{"kindnet-5bq7z", "kindnet-cni"}, want: checkResult{check: cniCheck, status: statusWarn,
			detail: "no known network plugin found; no sandbox guest starts until its isolation probe proves that NetworkPolicy is enforced"}},
		{name: "an unknown plugin on eks names the fix", values: eks, names: []string{"coredns-5d78c9869d-abcde", "coredns"}, want: checkResult{check: cniCheck, status: statusWarn, fix: sandboxIsolationFix, remedy: remedySandboxNetwork,
			detail: "no known network plugin found; no sandbox guest starts until its isolation probe proves that NetworkPolicy is enforced"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, cmp.Or(tt.values, "{}")))
			require.NoError(t, err)
			require.Equal(t, tt.want, cniEnforcement(tt.names, []byte(tt.daemonSet), []byte(tt.configMap), values))
		})
	}
}

// TestChangesOfAnInstallWithOpenSandboxes proves that a change stops on an open
// sandbox network only when it introduces it. The other checks of the preflight
// fail on this cluster, so the cases read the row of the network plugin.
func TestChangesOfAnInstallWithOpenSandboxes(t *testing.T) {
	testHome(t)
	runHolder(t, "me@host/run-1")
	const (
		open     = `"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"},"advanced":{"networkPolicy":{"enabled":true},"jobs":{"sandbox":{"securityGroupIds":[]}}}`
		grouped  = `"platform":"eks","domain":"a.example","admin":{"email":"admin@example.com"},"advanced":{"networkPolicy":{"enabled":true},"jobs":{"sandbox":{"securityGroupIds":["sg-0123456789abcdef0"]}}}`
		known    = "the installed release has this fault already, so it does not stop this change"
		openText = "the Amazon VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane"
		noENI    = "advanced.jobs.sandbox.securityGroupIds has no effect"
	)
	file := filepath.Join(t.TempDir(), "values.yaml")
	require.NoError(t, os.WriteFile(file, []byte("domain: a.example\n"), 0o600))
	preview := []string{"upgrade", "--chart", "/chart", "-f", file, "--allow-removed-values"}
	upgrade := append(slices.Clone(preview), "--apply", "--yes", "--confirm-release", testConfirmation, "--no-backup", "--no-maintenance", "--skip-verify")
	configSet := []string{"config", "set", "domain=b.example", "--chart", "/chart", "--apply", "--yes"}
	tests := []struct {
		name      string
		args      []string
		installed string
		planned   string
		podENI    string
		want      string
	}{
		{name: "preview of an upgrade with the fault of the release", args: preview, installed: open, planned: open, podENI: "true", want: "WARN +network policy enforcement: " + openText + ".*" + known},
		{name: "preview of an upgrade that introduces the fault", args: preview, installed: grouped, planned: open, podENI: "true", want: "FAIL +network policy enforcement: " + openText},
		{name: "upgrade with the fault of the release", args: upgrade, installed: open, planned: open, podENI: "true", want: "WARN +network policy enforcement\\n +" + openText + ".*" + known},
		{name: "upgrade that introduces the fault", args: upgrade, installed: grouped, planned: open, podENI: "true", want: "FAIL +network policy enforcement\\n +" + openText},
		{name: "upgrade with security groups that the plugin ignores, as before", args: upgrade, installed: grouped, planned: grouped, podENI: "false", want: "WARN +network policy enforcement\\n +" + noENI + ".*" + known},
		{name: "config set with the fault of the release", args: configSet, installed: open, planned: open, podENI: "true", want: "WARN +network policy enforcement\\n +" + openText + ".*" + known},
		{name: "config set that introduces the fault", args: configSet, installed: grouped, planned: open, podENI: "true", want: "FAIL +network policy enforcement\\n +" + openText},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "helm*list*", out: installed},
				{match: "helm*get values*", out: "{" + tt.installed + "}"},
				{match: "helm*get metadata*", out: deployed},
				{match: "helm*status nullify --output json", out: `{"version":3,"info":{"status":"deployed"}}`},
				{match: "helm*--dry-run=client*", out: `{"manifest":"kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n","chart":{"metadata":{"version":"1.2.0"},"values":{` + tt.planned + `}}}`},
				{match: "kubectl*version --output=json*", out: `{"serverVersion":{"gitVersion":"v1.32.2"}}`},
				{match: "kubectl*get configmap nullify-operator*", out: operator},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*get secret nullify-license*", out: licenseSecretJSON(t, euGatewayLicense)},
				{match: "kubectl*get pods --all-namespaces --output=jsonpath*", out: "aws-node-7xk2p\naws-node\naws-eks-nodeagent\n"},
				{match: "kubectl*get daemonset aws-node*", out: awsNode("true", tt.podENI)},
				{match: "kubectl*get configmap amazon-vpc-cni*", out: vpcCNIConfigMap("true")},
			})
			root, out := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			require.ErrorIs(t, root.Execute(), ErrChecksFailed)

			require.Regexp(t, tt.want, out.String())
		})
	}
}

func TestSCMRangeResults(t *testing.T) {
	const services = `{"items":[
		{"metadata":{"name":"kube-dns","namespace":"kube-system"},"spec":{"clusterIP":"10.96.0.10"}},
		{"metadata":{"name":"nullify-postgresql","namespace":"nullify"},"spec":{"clusterIP":"10.100.4.20"}},
		{"metadata":{"name":"nullify-temporal-headless","namespace":"nullify"},"spec":{"clusterIP":"None"}}]}`
	const pods = `{"items":[
		{"metadata":{"name":"nullify-api-6d9f7c8b5-x2k4p","namespace":"nullify"},"spec":{},"status":{"podIP":"10.244.1.12"}},
		{"metadata":{"name":"kube-proxy-q8z4n","namespace":"kube-system"},"spec":{"hostNetwork":true},"status":{"podIP":"10.0.1.5"}}]}`
	const fix = "list only the addresses of the servers, outside the pod and Service ranges of the cluster"
	const bitbucket, azure = "advanced.scm.bitbucketDataCenter.privateCIDRs", "advanced.scm.azureDevOpsServer.privateCIDRs"
	tests := []struct {
		name     string
		declared map[string][]string
		want     []checkResult
	}{
		{
			name:     "the node network of the servers",
			declared: map[string][]string{bitbucket: {"10.0.0.0/16"}},
			want:     []checkResult{{check: bitbucket, status: statusPass, detail: "10.0.0.0/16 holds no address of the cluster"}},
		},
		{
			name:     "the Service range",
			declared: map[string][]string{bitbucket: {"10.100.0.0/16"}},
			want:     []checkResult{{check: bitbucket, status: statusFail, detail: "10.100.0.0/16 holds 10.100.4.20 of the cluster (Service nullify/nullify-postgresql)", fix: fix}},
		},
		{
			name:     "the pod range",
			declared: map[string][]string{azure: {"10.244.0.0/16"}, bitbucket: {"192.168.4.0/24"}},
			want: []checkResult{
				{check: azure, status: statusFail, detail: "10.244.0.0/16 holds 10.244.1.12 of the cluster (Pod nullify/nullify-api-6d9f7c8b5-x2k4p)", fix: fix},
				{check: bitbucket, status: statusPass, detail: "192.168.4.0/24 holds no address of the cluster"},
			},
		},
		{
			name:     "not a CIDR",
			declared: map[string][]string{azure: {"10.244.0.0"}},
			want:     []checkResult{{check: azure, status: statusFail, detail: `"10.244.0.0" is not a CIDR`}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scmRangeResults(tt.declared, decodeJSON[serviceList](t, services), decodeJSON[podAddressList](t, pods))
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCheckToolsHelmVersion(t *testing.T) {
	tests := []struct {
		name       string
		helm       string
		wantStatus string
		wantFix    string
	}{
		{name: "helm 3.14", helm: "v3.14.2+gc309b6f", wantStatus: statusPass},
		{name: "helm 4", helm: "v4.0.0+g1", wantStatus: statusPass},
		{name: "helm 3.13", helm: "v3.13.3+g1", wantStatus: statusFail, wantFix: "install Helm 3.14 or later (https://helm.sh/docs/intro/install/)"},
		{name: "helm 3.11", helm: "v3.11.3+g1", wantStatus: statusFail, wantFix: "install Helm 3.14 or later (https://helm.sh/docs/intro/install/)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "helm version *", out: tt.helm}, {match: "kubectl version *", out: "clientVersion:\n  gitVersion: v1.31.0\n"}})
			r := &report{table: true}

			checkTools(t.Context(), r)

			require.Len(t, r.results, 2)
			require.Equal(t, "helm", r.results[0].check)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Equal(t, tt.wantFix, r.results[0].fix)
		})
	}
}

func TestUncoveredKubeAPICIDRs(t *testing.T) {
	tests := []struct {
		name                   string
		cidrs, addresses, want []string
	}{
		{name: "public service and private endpoint", cidrs: []string{"10.42.0.0/24"},
			addresses: []string{"10.42.0.1", "10.45.0.1", "10.45.0.1", "2001:db8::1"},
			want:      []string{"10.45.0.1/32", "2001:db8::1/128"}},
		{name: "dual stack", cidrs: []string{"10.42.0.0/24", "2001:db8::/32"},
			addresses: []string{"10.42.0.1", "2001:db8::1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, uncoveredKubeAPICIDRs(tt.cidrs, tt.addresses))
		})
	}
}

func TestProbeKubeAPICoversNewAndOldPolicies(t *testing.T) {
	noDialWait(t)
	tests := []struct {
		name, subjects string
		probeExit      int
		probeError     string
		want           string
	}{
		{name: "new chart reaches the Kubernetes API", subjects: `["api","toolbox"]`, want: statusPass},
		{name: "new chart reports unreachable Kubernetes API", subjects: `["api","toolbox"]`, probeExit: 1, probeError: "command terminated with exit code 1", want: statusFail},
		{name: "a lost kubectl exec says nothing about the Kubernetes API", subjects: `["api","toolbox"]`, probeExit: 1,
			probeError: "Unable to connect to the server: net/http: TLS handshake timeout", want: statusWarn},
		{name: "legacy chart lacks toolbox egress", subjects: `["api"]`, want: statusWarn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl --namespace nullify get networkpolicy nullify-kube-api -o json",
					out: `{"spec":{"podSelector":{"matchExpressions":[{"key":"app.kubernetes.io/component","operator":"In","values":` + tt.subjects + `}]}}}`},
				{match: "kubectl --namespace default get service kubernetes -o json", out: `{"spec":{"clusterIP":"10.0.0.10"}}`},
				{match: "kubectl --namespace nullify exec toolbox -c toolbox -- nc -z -w 10 10.0.0.10 443", exit: tt.probeExit, stderr: tt.probeError},
			})
			k := &kube{release: "nullify", namespace: "nullify"}
			box := &toolbox{k: k, pod: "toolbox"}
			values := &chartValues{}
			values.Advanced.NetworkPolicy.Enabled = true
			values.Advanced.NetworkPolicy.KubeAPICIDRs = []string{"10.0.0.0/24"}
			r := &report{table: true}

			probeKubeAPI(t.Context(), k, box, values, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

func TestDoctorAppOrigin(t *testing.T) {
	for _, tt := range []struct {
		name    string
		ingress string
		test    bool
		origin  string
		failed  bool
	}{
		{"kind", "none", true, "http://localhost:18080", false},
		{"loopback IPv4", "none", true, "http://127.0.0.1:18080", false},
		{"loopback IPv6", "none", true, "http://[::1]:18080", false},
		{"private HTTPS", "none", false, "https://nullify.intranet:8443", false},
		{"routed", "ingress", false, "https://nullify.example", false},
		{"routed test loopback", "gateway", true, "https://localhost", true},
		{"production localhost", "none", false, "https://localhost:18080", true},
		{"production localhost subdomain", "none", false, "https://ui.LocalHost.", true},
		{"production loopback IPv4", "none", false, "https://127.0.0.1", true},
		{"production loopback IPv6", "ingress", false, "https://[::1]", true},
		{"production HTTP", "none", false, "http://nullify.example", true},
		{"test missing origin", "none", true, "", true},
		{"test relative URL", "none", true, "/api", true},
		{"unexpected UI path", "none", false, "https://nullify.example/api", true},
		{"embedded credentials", "none", false, "https://test:key@nullify.example", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var values chartValues
			values.Ingress.Mode = tt.ingress
			values.Advanced.Install.TestInstall = tt.test
			values.facts.PublicURL = map[string]string{"ui": tt.origin, "api": tt.origin + "/api"}
			r := &report{table: true}

			checkIngress(t.Context(), testKube(), &values, r)

			require.Equal(t, tt.failed, r.failed > 0)
			if !tt.failed {
				require.Equal(t, tt.origin, values.appURL())
			}
		})
	}
}

func TestDoctorOperatorFacts(t *testing.T) {
	obj := manifestObject{Data: map[string]string{
		"facts.json": `{"publicURL":{"ui":"https://app.example","api":"https://app.example/api"},"billingMode":"remote","aiMode":"nullifyGateway"}`,
	}}
	facts, err := obj.facts()
	require.NoError(t, err)
	values := chartValues{facts: facts, Webhooks: "direct"}
	values.AI.Enabled = true
	r := &report{table: true}

	checkWebhooks(&values, r)
	checkAI(&values, r)

	require.Equal(t, []checkResult{
		{check: "webhooks", status: statusPass, detail: "direct: the git servers send events to https://app.example/api/core/github/webhook"},
		{check: "ai providers", status: statusPass, detail: "Nullify gateway"},
	}, r.results)

	values.facts.PublicURL = map[string]string{"api": "https://app.example/api"}
	require.Equal(t, "https://app.example", values.appURL())
}

func TestDoctorAIProviders(t *testing.T) {
	for _, tt := range []struct {
		name     string
		mode     string
		billing  string
		enabled  bool
		provider string
		failure  string
	}{
		{"remote gateway", "nullifyGateway", "remote", true, "", ""},
		{"connected local gateway", "nullifyGateway", "local", true, "", ""},
		{"offline gateway", "nullifyGateway", "offline", true, "", "billing.mode"},
		{"disabled gateway", "nullifyGateway", "remote", false, "", "ai.enabled"},
		{"gateway with credentials", "nullifyGateway", "local", true, "anthropic", "ai.providers"},
		{"missing BYO provider", "byo", "offline", true, "", "ai.providers"},
		{"missing customer gateway", "customerGateway", "local", true, "", "ai.providers"},
		{"legacy chart", "", "", true, "", "ai.providers"},
		{"BYO", "byo", "offline", true, "anthropic", ""},
		{"customer gateway", "customerGateway", "offline", true, "openai-compatible", ""},
		{"AI off", "byo", "offline", false, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := chartValues{facts: chartFacts{AIMode: tt.mode, BillingMode: tt.billing}}
			values.AI.Enabled = tt.enabled
			if tt.provider != "" {
				values.AI.Providers = []aiProvider{{Type: tt.provider}}
			}
			r := &report{table: true}

			checkAI(&values, r)

			if tt.failure == "" {
				require.Zero(t, r.failed)
				return
			}
			require.Equal(t, 1, r.failed)
			require.Equal(t, tt.failure, r.results[0].check)
		})
	}
}

// TestDoctorSaysThatItWasInterrupted sends a signal after the first rows.
func TestCheckIdentity(t *testing.T) {
	for _, tt := range []struct {
		name, values string
		published    bool
		want         []string
	}{
		{name: "an administrator by email", values: `{"admin":{"email":"admin@example.com"}}`},
		{name: "an administrator by subject", values: `{"admin":{"subject":"00000000-0000-0000-0000-000000000009"}}`},
		{name: "a role mapping", values: `{"identity":{"roleMapping":[{"group":"admins","role":"admin"}]}}`},
		{name: "everybody is an administrator", values: `{"identity":{"defaultRole":"admin"}}`},
		{name: "everybody is a viewer", values: `{"identity":{"defaultRole":"viewer"}}`, want: []string{"admin.email"}},
		{name: "nobody has a role", values: `{}`, want: []string{"admin.email"}},
		{name: "dex without connectors fails", values: `{"admin":{"email":"admin@example.com"},"identity":{"mode":"dex"}}`, want: []string{"identity.dex.connectors"}},
		{name: "gitops published dex values omit connectors without failing", values: `{"admin":{"email":"admin@example.com"},"identity":{"mode":"dex"}}`, published: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			values.published = tt.published
			r := &report{table: true}

			checkIdentity(values, r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.check)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestDoctorSaysThatItWasInterrupted(t *testing.T) {
	signals := make(chan os.Signal)
	saved := notifySignals
	received := make(chan struct{})
	var once sync.Once
	notifySignals = func() (<-chan os.Signal, func()) { return signals, func() { once.Do(func() { close(received) }) } }
	t.Cleanup(func() { notifySignals = saved })
	fakeTools(t, []response{{match: "helm*list*", out: "[]"}, {match: "kubectl*version*", out: `{"serverVersion":{"major":"1","minor":"33","gitVersion":"v1.33.1"}}`}})
	out := &stopWriter{text: "kubernetes version", cancel: func() {
		signals <- os.Interrupt
		<-received
		time.Sleep(100 * time.Millisecond)
	}}
	cmd := New(Options{})
	cmd.SetOut(struct{ io.Writer }{out})
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"doctor", "--kube-context", "prod"})

	err := cmd.ExecuteContext(t.Context())

	require.ErrorIs(t, err, ErrInterrupted)
	require.NotErrorIs(t, err, ErrChecksFailed)
	var got *failure
	require.ErrorAs(t, err, &got)
	require.Equal(t, "nullify selfhosted doctor --kube-context prod", got.next)
	rows := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Contains(t, rows[len(rows)-1], "kubernetes version", "no row after the signal")
}
