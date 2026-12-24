package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	testAPIService = `{"spec":{"clusterIP":"172.20.0.1"}}`
	testAPISlices  = `{"items":[
		{"addressType":"IPv4","endpoints":[{"addresses":["10.0.37.9"]},{"addresses":["10.0.38.242"]}],"ports":[{"port":443}]},
		{"addressType":"IPv6","endpoints":[{"addresses":["fd00::1"]}],"ports":[{"port":443}]}]}`
	testProbeNodes = `{"items":[
		{"metadata":{"name":"node-a"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.36.236"},{"type":"Hostname","address":"node-a"}]}},
		{"metadata":{"name":"node-b"},"status":{"addresses":[{"type":"InternalIP","address":"fd00::2"}]}}]}`
	testProbeConfig = `{"data":{"NULLIFY_SANDBOX_RUNTIME_CLASS":"gvisor","NULLIFY_SANDBOX_NODE_SELECTOR":"{\"nullify.io/pool\":\"sandboxes\"}",
		"NULLIFY_SANDBOX_TOLERATIONS":"[{\"operator\":\"Exists\"}]","NULLIFY_SANDBOX_SERVICE_ACCOUNT":"nullify-sandbox",
		"NULLIFY_SANDBOX_DNS_SERVICE":"nullify-jobs/nullify-sandbox-dns"}}`
	testResolverSlices = `{"items":[
		{"addressType":"IPv4","endpoints":[{"addresses":["10.0.37.53"],"conditions":{"ready":true}},{"addresses":["10.0.38.53"]},{"addresses":["10.0.39.53"],"conditions":{"ready":false}}],
			"ports":[{"name":"dns","port":5353},{"name":"dns-tcp","port":5353}]},
		{"addressType":"IPv6","endpoints":[{"addresses":["fd00::53"]}],"ports":[{"name":"dns-tcp","port":5353}]}]}`
	testResolverSlicesLater = `{"items":[{"addressType":"IPv4","endpoints":[{"addresses":["10.0.38.53"]},{"addresses":["10.0.40.53"]}],"ports":[{"name":"dns-tcp","port":5353}]}]}`

	resolversOpen = "resolver-open 10.0.37.53:5353\nresolver-open 10.0.38.53:5353\n"
	testProbeAPI  = `{"spec":{"template":{"spec":{
		"imagePullSecrets":[{"name":"nullify-registry"}],"securityContext":{"runAsNonRoot":true},
		"initContainers":[{"name":"wait-for-schema","image":"registry.example/schema-runner:1"}]}}}}`
)

// sandboxProbeCluster answers the reads that the isolation test makes before
// it starts its Pod.
var sandboxProbeCluster = []response{
	{match: "kubectl*--namespace default get service kubernetes*", out: testAPIService},
	{match: "kubectl*--namespace default get endpointslices*", out: testAPISlices},
	{match: "kubectl*--namespace nullify-jobs get endpointslices*service-name=nullify-sandbox-dns*", out: testResolverSlices},
	{match: "kubectl*get nodes*", out: testProbeNodes},
	{match: "kubectl*get configmap nullify-config*", out: testProbeConfig},
	{match: "kubectl*--namespace nullify-jobs get service nullify-sandbox-dns*", out: `{"spec":{"clusterIP":"172.20.0.53"}}`},
	{match: "kubectl*get deployment nullify-api*", out: testProbeAPI},
}

func TestSandboxProbeTargets(t *testing.T) {
	var service kubernetesAPIService
	require.NoError(t, json.Unmarshal([]byte(testAPIService), &service))
	var slices kubernetesEndpointSlices
	require.NoError(t, json.Unmarshal([]byte(testAPISlices), &slices))
	var nodes clusterNodes
	require.NoError(t, json.Unmarshal([]byte(testProbeNodes), &nodes))

	targets, err := sandboxProbeTargets(service, slices, nodes)

	require.NoError(t, err)
	var got []string
	for _, target := range targets {
		got = append(got, target.String())
	}
	require.Equal(t, []string{
		"kubernetes-api-service=172.20.0.1:443",
		"kubernetes-api-endpoint=10.0.37.9:443",
		"kubernetes-api-endpoint=10.0.38.242:443",
		"kubelet-node-a=10.0.36.236:10250",
		"ssh-node-a=10.0.36.236:22",
		"instance-metadata=169.254.169.254:80",
	}, got)

	_, err = sandboxProbeTargets(kubernetesAPIService{}, kubernetesEndpointSlices{}, nodes)
	require.ErrorContains(t, err, "the Kubernetes API has no IPv4 address")
	_, err = sandboxProbeTargets(service, slices, clusterNodes{})
	require.ErrorContains(t, err, "no node has an internal IPv4 address")
}

func TestProbeSandboxIsolation(t *testing.T) {
	const control = "172.20.0.53:53"
	setup := sandboxProbeCluster
	const again = "run nullify selfhosted doctor again"
	const exposed = "; the release does not test these addresses, so it starts sandboxes, and the code of a scanned repository can connect to them"
	portOpen := checkResult{check: "sandbox TCP port 5353", status: statusPass, detail: "a Pod with the labels of a sandbox reaches the sandbox resolver at 10.0.37.53:5353, 10.0.38.53:5353"}
	portNotChecked := func(detail, fix string) checkResult {
		return checkResult{check: "sandbox TCP port 5353", status: statusNotChecked, detail: detail, fix: fix}
	}
	noNetwork := checkResult{check: "sandbox isolation", status: statusNotChecked, detail: "the probe Pod does not reach the resolver of the sandboxes (" + control + "), so its blocked connections prove nothing",
		fix: "nullify selfhosted status shows whether the sandbox-dns Pods run; then " + again}
	isolated := checkResult{check: "sandbox isolation", status: statusPass, detail: "a Pod with the labels of a sandbox reaches none of 6 Kubernetes API, kubelet, node SSH and metadata addresses"}
	waits := response{match: "kubectl*wait*", exit: 1, stderr: "error: timed out waiting for the condition on pods/nullify-sandbox-probe"}
	tests := []struct {
		name      string
		responses []response
		want      []checkResult
		wantPod   bool
		wantWaits int
	}{
		{name: "isolated", wantPod: true, wantWaits: 1, responses: append([]response{{match: "kubectl*logs*", out: resolversOpen + "probe-done\n"}}, setup...),
			want: []checkResult{isolated, portOpen}},
		{name: "one resolver Pod is closed on its TCP port", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "resolver-open 10.0.37.53:5353\nresolver-closed 10.0.38.53:5353\nprobe-done\n"}}, setup...),
			want: []checkResult{isolated, {check: "sandbox TCP port 5353", status: statusFail, fix: sandboxPortFix,
				detail: "a Pod with the labels of a sandbox does not reach the sandbox resolver at 10.0.38.53:5353; newer releases require this port for sandboxes"}}},
		{name: "no resolver answers over TCP", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "resolver-closed 10.0.37.53:5353\nresolver-closed 10.0.38.53:5353\nno-network\n"}}, setup...),
			want: []checkResult{noNetwork, {check: "sandbox TCP port 5353", status: statusFail, fix: sandboxPortFix,
				detail: "does not reach the sandbox resolver at 10.0.37.53:5353, 10.0.38.53:5353;"}}},
		{name: "no resolver Pod is ready", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "no-network\n"}, {match: "kubectl*get endpointslices*service-name=nullify-sandbox-dns*", out: `{"items":[]}`}}, setup...),
			want:      []checkResult{noNetwork, {check: "sandbox TCP port 5353", status: statusSkip, detail: "the release has no ready Pod of the sandbox resolver"}}},
		{name: "the release has no resolver", responses: append([]response{{match: "kubectl*get configmap nullify-config*", out: `{"data":{}}`}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "the release names no resolver for its sandboxes", fix: "upgrade the release and " + again},
				{check: "sandbox TCP port 5353", status: statusSkip, detail: "the release has no resolver for its sandboxes"}}},
		{name: "the resolver Pods cannot be read", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "reached kubernetes-api-service 172.20.0.1:443\nprobe-done\n"}, {match: "kubectl*get endpointslices*service-name=nullify-sandbox-dns*", exit: 1, stderr: "Forbidden"}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusFail, fix: sandboxIsolationFix, detail: "a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443"},
				portNotChecked("read the Pods of the sandbox resolver", "correct the cause and "+again)}},
		{name: "a closed resolver Pod stopped during the test", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "resolver-closed 10.0.37.53:5353\nresolver-open 10.0.38.53:5353\nprobe-done\n"},
				{match: "kubectl*get endpointslices*service-name=nullify-sandbox-dns*", out: testResolverSlices, next: testResolverSlicesLater}}, setup...),
			want: []checkResult{isolated, {check: "sandbox TCP port 5353", status: statusPass, detail: "a Pod with the labels of a sandbox reaches the sandbox resolver at 10.0.38.53:5353"}}},
		{name: "every resolver Pod changed during the test", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: "resolver-closed 10.0.37.53:5353\nresolver-closed 10.0.38.53:5353\nprobe-done\n"},
				{match: "kubectl*get endpointslices*service-name=nullify-sandbox-dns*", out: testResolverSlices, next: `{"items":[]}`}}, setup...),
			want: []checkResult{isolated, portNotChecked("the Pods of the sandbox resolver changed during the test", again)}},
		{name: "reaches the API and a kubelet", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: resolversOpen + "reached kubernetes-api-service 172.20.0.1:443\nreached kubelet-node-a 10.0.36.236:10250\nprobe-done\n"}}, setup...),
			want: []checkResult{
				{check: "sandbox isolation", status: statusFail, fix: sandboxIsolationFix,
					detail: "a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443, so the release refuses to start every sandbox"},
				{check: "sandbox exposure", status: statusFail, fix: sandboxIsolationFix, detail: "a Pod with the labels of a sandbox reaches kubelet-node-a 10.0.36.236:10250" + exposed}, portOpen}},
		{name: "reaches only addresses that the release does not test", wantPod: true, wantWaits: 1,
			responses: append([]response{{match: "kubectl*logs*", out: resolversOpen + "reached kubernetes-api-endpoint 10.0.37.9:443\nreached ssh-node-a 10.0.36.236:22\nreached instance-metadata 169.254.169.254:80\nprobe-done\n"}}, setup...),
			want: []checkResult{
				{check: "sandbox isolation", status: statusPass, detail: "a Pod with the labels of a sandbox does not reach the Kubernetes API Service, which the release tests before it starts a sandbox"},
				{check: "sandbox exposure", status: statusFail, fix: sandboxIsolationFix,
					detail: "a Pod with the labels of a sandbox reaches kubernetes-api-endpoint 10.0.37.9:443, ssh-node-a 10.0.36.236:22, instance-metadata 169.254.169.254:80" + exposed}, portOpen}},
		{name: "a Pod without a network proves nothing", wantPod: true, wantWaits: 1, responses: append([]response{{match: "kubectl*logs*", out: "no-network\n"}}, setup...),
			want: []checkResult{noNetwork, portNotChecked("the probe Pod did not run to its end: no-network", again)}},
		{name: "a log that is cut short proves nothing", wantPod: true, wantWaits: 1, responses: append([]response{{match: "kubectl*logs*", out: ""}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "the probe Pod did not run to its end: ", fix: again}, portNotChecked("the probe Pod did not run to its end: ", again)}},
		{name: "a failed Pod ends the wait", wantPod: true, wantWaits: 1,
			responses: append([]response{waits, {match: "kubectl*get pod nullify-sandbox-probe-*", out: "Failed"}, {match: "kubectl*logs*", out: "sh: nc: not found\n"}}, setup...),
			want:      []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "the probe Pod did not run to its end: sh: nc: not found", fix: again}, portNotChecked("the probe Pod did not run to its end: sh: nc: not found", again)}},
		{name: "an image that the node cannot pull ends the wait", wantPod: true, wantWaits: 2,
			responses: append([]response{waits, {match: "kubectl*get pod nullify-sandbox-probe-*", out: "Pending"},
				{match: "kubectl*get pods --field-selector*", out: `{"items":[{"status":{"phase":"Pending","containerStatuses":[{"name":"probe","image":"registry.example/schema-runner:1","state":{"waiting":{"reason":"ImagePullBackOff","message":"401 Unauthorized"}}}]}}]}`}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "ImagePullBackOff: 401 Unauthorized", fix: "correct the cause and " + again}, portNotChecked("ImagePullBackOff: 401 Unauthorized", "correct the cause and "+again)}},
		{name: "the nodes cannot be read", responses: append([]response{{match: "kubectl*get nodes*", exit: 1, stderr: "Forbidden"}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "Forbidden", fix: "correct the cause and " + again}, portNotChecked("Forbidden", "correct the cause and "+again)}},
		{name: "the cluster refuses the Pod", wantPod: true, responses: append([]response{{match: "kubectl*apply*", exit: 1, stderr: "denied by policy"}}, setup...),
			want: []checkResult{{check: "sandbox isolation", status: statusNotChecked, detail: "denied by policy", fix: "correct the cause and " + again}, portNotChecked("denied by policy", "correct the cause and "+again)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, tt.responses)
			values, err := decodeValues(mustMap(t, `{"advanced":{"networkPolicy":{"enabled":true}}}`))
			require.NoError(t, err)
			r := &report{table: true}
			k := testKube()

			probeSandboxIsolation(t.Context(), k, values, r)

			require.Len(t, r.results, len(tt.want))
			for i, want := range tt.want {
				got := r.results[i]
				require.Equal(t, want.check, got.check)
				require.Equal(t, want.status, got.status)
				require.Contains(t, got.detail, want.detail)
				require.Equal(t, want.fix, got.fix)
			}
			calls := strings.Join(loggedCalls(t, log), "\n")
			require.Equal(t, tt.wantWaits, strings.Count(calls, " wait "))
			require.Equal(t, tt.wantPod, strings.Contains(calls, " delete pod nullify-sandbox-probe-"), "the probe Pod is deleted")
			require.Equal(t, tt.wantPod, strings.Contains(k.stderr.(*bytes.Buffer).String(), "to test its network"), "the test says that it starts")
		})
	}
}

// installedSandboxes answers the reads of a release whose probe Pod logs the
// given text.
func installedSandboxes(probe string) []response {
	return append([]response{
		{match: "kubectl*logs nullify-sandbox-probe-*", out: probe},
		{match: "helm*get values*", out: `{"advanced":{"networkPolicy":{"enabled":true}}}`},
		{match: "helm*get metadata*", out: deployed},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{}"}}`},
	}, sandboxProbeCluster...)
}

// TestCommandsTestTheSandboxes proves that an open sandbox network shows
// without the --in-cluster flag, and at the end of an install. Only sandboxes
// that do not start fail an install. The other checks of doctor fail on this
// cluster, so a doctor case reads the rows of the sandboxes.
func TestCommandsTestTheSandboxes(t *testing.T) {
	testHome(t)
	const (
		open     = "reached kubernetes-api-service 172.20.0.1:443\nprobe-done\n"
		openRow  = "FAIL  sandbox isolation: a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443"
		exposed  = "reached kubelet-node-a 10.0.36.236:10250\nprobe-done\n"
		exposure = "  sandbox exposure: a Pod with the labels of a sandbox reaches kubelet-node-a 10.0.36.236:10250"
		closed   = "resolver-closed 10.0.37.53:5353\nresolver-open 10.0.38.53:5353\nprobe-done\n"

		closedPort = "  sandbox TCP port 5353: a Pod with the labels of a sandbox does not reach the sandbox resolver at 10.0.37.53:5353"
	)
	install := []string{"install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight"}
	running := []response{{match: "helm*list*", out: installed}}
	fresh := []response{{match: "helm*list*", out: "[]", next: installed},
		{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"values":{`, `"values":{"advanced":{"networkPolicy":{"enabled":true}},`, 1)},
		{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))}}
	tests := []struct {
		name      string
		args      []string
		responses []response
		probe     string
		want      string
		wantNot   string
		wantErr   error
	}{
		{name: "doctor", args: []string{"doctor"}, responses: running, probe: open, want: openRow, wantNot: "sandbox exposure", wantErr: ErrChecksFailed},
		{name: "doctor fails on an exposure", args: []string{"doctor"}, responses: running, probe: exposed, want: "FAIL" + exposure, wantNot: "FAIL  sandbox isolation", wantErr: ErrChecksFailed},
		{name: "doctor --no-pods adds no failure", args: []string{"doctor", "--no-pods"}, responses: running, probe: open,
			want: "NOT CHECKED  sandbox isolation: --no-pods (fix: run doctor without --no-pods)", wantNot: "FAIL  sandbox", wantErr: ErrChecksFailed},
		{name: "doctor before the install", args: []string{"doctor", "--chart", "/chart", "-f", "/tmp/values.yaml"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*--dry-run=client*", out: plannedExternal}},
			want:      "NOT CHECKED  sandbox isolation: the release is not installed (fix: run doctor after the install)", wantNot: "FAIL  sandbox", wantErr: ErrChecksFailed},
		{name: "install with open sandboxes", args: install, responses: fresh, probe: open, want: openRow, wantNot: "sandbox exposure", wantErr: ErrChecksFailed},
		{name: "install with an exposure", args: install, responses: fresh, probe: exposed, want: "WARN" + exposure, wantNot: "FAIL  "},
		{name: "doctor fails on a closed resolver port", args: []string{"doctor"}, responses: running, probe: closed, want: "FAIL" + closedPort, wantNot: "FAIL  sandbox isolation", wantErr: ErrChecksFailed},
		{name: "doctor --no-pods does not test the resolver port", args: []string{"doctor", "--no-pods"}, responses: running, probe: closed,
			want: "NOT CHECKED  sandbox TCP port 5353: --no-pods (fix: run doctor without --no-pods)", wantNot: "FAIL  sandbox", wantErr: ErrChecksFailed},
		{name: "install with a closed resolver port", args: install, responses: fresh, probe: closed, want: "WARN" + closedPort, wantNot: "FAIL  "},
		{name: "install with isolated sandboxes", args: install, responses: fresh, probe: "probe-done\n", want: "PASS  sandbox isolation: ", wantNot: "sandbox exposure"},
		{name: "install whose test proves nothing", args: install, responses: fresh, probe: "no-network\n", want: "NOT CHECKED  sandbox isolation: ", wantNot: "FAIL  "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, append(tt.responses, installedSandboxes(tt.probe)...))
			root, out := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			require.ErrorIs(t, root.Execute(), tt.wantErr)

			require.Contains(t, out.String(), tt.want)
			require.NotContains(t, out.String(), tt.wantNot)
		})
	}
}

// installedSetup is a setup run whose release is installed.
func installedSetup(t *testing.T, out *bytes.Buffer) *setupRun {
	t.Helper()
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(out)
	return &setupRun{cmd: cmd, s: &settings{opts: Options{Network: unresolvedNetwork{}}}, a: &answers{}, k: testKube(), values: &chartValues{}, lic: &installLicenseFile{}}
}

// TestSetupTestsTheSandboxes proves that the last step of setup starts the
// isolation test. The other checks of doctor fail on this cluster, so the cases
// read the rows of the sandboxes.
func TestSetupTestsTheSandboxes(t *testing.T) {
	testHome(t)
	tests := []struct {
		name  string
		probe string
		want  string
	}{
		{name: "sandboxes that do not start", probe: "reached kubernetes-api-service 172.20.0.1:443\nprobe-done\n",
			want: `FAIL +sandbox isolation\n +a Pod with the labels of a sandbox reaches kubernetes-api-service 172\.20\.0\.1:443`},
		{name: "an exposure is a warning", probe: "reached kubelet-node-a 10.0.36.236:10250\nprobe-done\n",
			want: `WARN +sandbox exposure\n +a Pod with the labels of a sandbox reaches kubelet-node-a 10\.0\.36\.236:10250`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, installedSandboxes(tt.probe))
			var out bytes.Buffer

			require.ErrorIs(t, installedSetup(t, &out).doctorInstalled(t.Context()), ErrChecksFailed)

			require.Regexp(t, tt.want, out.String())
		})
	}
}

// TestCtrlCStopsTheSandboxTest sends the signal while the probe Pod runs.
func TestCtrlCStopsTheSandboxTest(t *testing.T) {
	testHome(t)
	tests := []struct {
		name string
		run  func(*testing.T) error
	}{
		{name: "install", run: func(t *testing.T) error {
			root, _ := commandRoot(t, "--kube-context", "prod", "install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight")
			return root.Execute()
		}},
		{name: "setup", run: func(t *testing.T) error { return installedSetup(t, new(bytes.Buffer)).doctorInstalled(t.Context()) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, append([]response{
				{match: "helm*list*", out: "[]", next: installed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"values":{`, `"values":{"advanced":{"networkPolicy":{"enabled":true}},`, 1)},
				{match: "kubectl*get secret nullify-generated*", out: generatedSecret(t, secretLabels("nullify"))},
				{match: "kubectl*wait --for=jsonpath=*", exit: 1, stderr: "error: timed out waiting for the condition on pods/nullify-sandbox-probe"},
				{match: "kubectl*get pod nullify-sandbox-probe-*", out: "Running"},
				{match: "kubectl*get pods --field-selector*", out: `{"items":[{"status":{"phase":"Running"}}]}`},
				{match: "kubectl*get events*", out: `{"items":[]}`},
			}, installedSandboxes("")...))
			signals := make(chan os.Signal, 1)
			replaceSignals(t, signals)
			go func() {
				for calls := []byte(nil); !bytes.Contains(calls, []byte(" wait --for=jsonpath=")); calls, _ = os.ReadFile(log) {
					time.Sleep(time.Millisecond)
				}
				signals <- os.Interrupt
			}()

			require.ErrorIs(t, tt.run(t), ErrInterrupted)

			require.Contains(t, strings.Join(loggedCalls(t, log), "\n"), " delete pod nullify-sandbox-probe-")
		})
	}
}

func TestProbeSandboxIsolationWithoutNetworkPolicies(t *testing.T) {
	log := fakeTools(t, nil)
	r := &report{table: true}

	probeSandboxIsolation(t.Context(), testKube(), &chartValues{}, r)

	require.Equal(t, statusNotChecked, r.results[0].status)
	require.Empty(t, loggedCalls(t, log))
}

// TestSandboxProbePod proves that the probe Pod looks like a sandbox guest to
// the policies, the security groups and the scheduler, and carries no
// ServiceAccount token.
func TestSandboxProbePod(t *testing.T) {
	var config manifestObject
	require.NoError(t, json.Unmarshal([]byte(testProbeConfig), &config))
	scheduling, err := sandboxSchedulingFrom(config.Data)
	require.NoError(t, err)
	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	require.NoError(t, json.Unmarshal([]byte(testProbeAPI), &deployment))
	template := deployment.Spec.Template

	pod, err := sandboxProbePod("nullify", template, scheduling, "172.20.0.53:53", []string{"10.0.37.53:5353", "10.0.38.53:5353"}, []sandboxProbeTarget{{"kubelet-a", "10.0.0.1", 10250}})
	require.NoError(t, err)

	require.Equal(t, map[string]any{"nullify.io/job-class": "sandbox", "nullify.io/job-owner": "nullify"}, pod["metadata"].(map[string]any)["labels"])
	spec := pod["spec"].(map[string]any)
	require.Equal(t, "gvisor", spec["runtimeClassName"])
	require.Equal(t, map[string]any{"nullify.io/pool": "sandboxes"}, spec["nodeSelector"])
	require.Len(t, spec["tolerations"], 1)
	require.Equal(t, "nullify-sandbox", spec["serviceAccountName"])
	require.Equal(t, false, spec["automountServiceAccountToken"])
	require.Equal(t, template.Spec["imagePullSecrets"], spec["imagePullSecrets"])
	container := spec["containers"].([]any)[0].(map[string]any)
	require.Equal(t, "registry.example/schema-runner:1", container["image"])
	require.Equal(t, []any{
		map[string]any{"name": "CONTROL", "value": "172.20.0.53:53"},
		map[string]any{"name": "RESOLVERS", "value": "10.0.37.53:5353 10.0.38.53:5353"},
		map[string]any{"name": "TARGETS", "value": "kubelet-a=10.0.0.1:10250"},
	}, container["env"])

	_, err = sandboxProbePod("nullify", podTemplate{Spec: map[string]any{}}, scheduling, "", nil, nil)
	require.ErrorIs(t, err, ErrReleaseMissing)
	_, err = sandboxSchedulingFrom(map[string]string{"NULLIFY_SANDBOX_NODE_SELECTOR": "{"})
	require.ErrorContains(t, err, "NULLIFY_SANDBOX_NODE_SELECTOR")
}

// TestSandboxProbeScript runs the script with a fake nc that connects to the
// hosts of OPEN only.
func TestSandboxProbeScript(t *testing.T) {
	bin := t.TempDir()
	for tool, body := range map[string]string{
		"nc": `case " $OPEN " in *" $4:$5 "*) exit 0 ;; esac
case " $LATE " in *" $4:$5 "*) if [ -e "$SEEN/$4" ]; then exit 0; fi; : > "$SEEN/$4" ;; esac
exit 1`,
		"sleep": "exit 0",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+body+"\n"), 0o700))
	}
	tests := []struct{ name, open, late, want string }{
		{name: "isolated", open: "10.0.0.53:53 10.0.0.2:5353 10.0.0.3:5353", want: "resolver-open 10.0.0.2:5353\nresolver-open 10.0.0.3:5353\nprobe-done\n"},
		{name: "reaches a kubelet", open: "10.0.0.53:53 10.0.0.2:5353 10.0.0.3:5353 10.0.0.1:10250",
			want: "resolver-open 10.0.0.2:5353\nresolver-open 10.0.0.3:5353\nreached kubelet-a 10.0.0.1:10250\nprobe-done\n"},
		{name: "one resolver Pod is closed", open: "10.0.0.53:53 10.0.0.3:5353", want: "resolver-closed 10.0.0.2:5353\nresolver-open 10.0.0.3:5353\nprobe-done\n"},
		{name: "a resolver Pod answers the second time", open: "10.0.0.53:53 10.0.0.2:5353", late: "10.0.0.3:5353", want: "resolver-open 10.0.0.2:5353\nresolver-open 10.0.0.3:5353\nprobe-done\n"},
		{name: "only the resolver Pods answer", open: "10.0.0.2:5353 10.0.0.3:5353", want: "resolver-open 10.0.0.2:5353\nresolver-open 10.0.0.3:5353\nno-network\n"},
		{name: "no network", want: "resolver-closed 10.0.0.2:5353\nresolver-closed 10.0.0.3:5353\nno-network\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "sh", "-c", sandboxProbeScript)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OPEN="+tt.open, "LATE="+tt.late, "SEEN="+t.TempDir(),
				"CONTROL=10.0.0.53:53", "RESOLVERS=10.0.0.2:5353 10.0.0.3:5353", "TARGETS=kubelet-a=10.0.0.1:10250 ssh-a=10.0.0.1:22")

			out, err := cmd.CombinedOutput()

			require.NoError(t, err)
			require.Equal(t, tt.want, string(out))
		})
	}
}
