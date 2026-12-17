package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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
	testProbeAPI = `{"spec":{"template":{"spec":{
		"imagePullSecrets":[{"name":"nullify-registry"}],"securityContext":{"runAsNonRoot":true},
		"initContainers":[{"name":"wait-for-schema","image":"registry.example/schema-runner:1"}]}}}}`
)

// sandboxProbeCluster answers the reads that the isolation test makes before
// it starts its Pod.
var sandboxProbeCluster = []response{
	{match: "kubectl*--namespace default get service kubernetes*", out: testAPIService},
	{match: "kubectl*get endpointslices*", out: testAPISlices},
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
	tests := []struct {
		name      string
		responses []response
		want      checkResult
		wantPod   bool
	}{
		{name: "isolated", wantPod: true, responses: append([]response{{match: "kubectl*logs*", out: "probe-done\n"}}, setup...),
			want: checkResult{status: statusPass, detail: "a Pod with the labels of a sandbox reaches none of 6 Kubernetes API, kubelet, node SSH and metadata addresses"}},
		{name: "reaches the API and a kubelet", wantPod: true,
			responses: append([]response{{match: "kubectl*logs*", out: "reached kubernetes-api-service 172.20.0.1:443\nreached kubelet-node-a 10.0.36.236:10250\nprobe-done\n"}}, setup...),
			want: checkResult{status: statusFail, fix: sandboxIsolationFix,
				detail: "a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443, kubelet-node-a 10.0.36.236:10250"}},
		{name: "a Pod without a network proves nothing", wantPod: true, responses: append([]response{{match: "kubectl*logs*", out: "no-network\n"}}, setup...),
			want: checkResult{status: statusNotChecked, detail: "the probe Pod does not reach the resolver of the sandboxes (" + control + "), so its blocked connections prove nothing",
				fix: "nullify selfhosted status shows whether the sandbox-dns Pods run; then " + again}},
		{name: "a log that is cut short proves nothing", wantPod: true, responses: append([]response{{match: "kubectl*logs*", out: ""}}, setup...),
			want: checkResult{status: statusNotChecked, detail: "the probe Pod did not run to its end: ", fix: again}},
		{name: "the nodes cannot be read", responses: append([]response{{match: "kubectl*get nodes*", exit: 1, stderr: "Forbidden"}}, setup...),
			want: checkResult{status: statusNotChecked, detail: "Forbidden", fix: "correct the cause and " + again}},
		{name: "the cluster refuses the Pod", wantPod: true, responses: append([]response{{match: "kubectl*apply*", exit: 1, stderr: "denied by policy"}}, setup...),
			want: checkResult{status: statusNotChecked, detail: "denied by policy", fix: "correct the cause and " + again}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, tt.responses)
			values, err := decodeValues(mustMap(t, `{"advanced":{"networkPolicy":{"enabled":true}}}`))
			require.NoError(t, err)
			r := &report{table: true}

			probeSandboxIsolation(t.Context(), testKube(), values, r)

			require.Len(t, r.results, 1)
			got := r.results[0]
			require.Equal(t, sandboxIsolationCheck, got.check)
			require.Equal(t, tt.want.status, got.status)
			require.Contains(t, got.detail, tt.want.detail)
			require.Equal(t, tt.want.fix, got.fix)
			calls := strings.Join(loggedCalls(t, log), "\n")
			require.Equal(t, tt.wantPod, strings.Contains(calls, " delete pod nullify-sandbox-probe-"), "the probe Pod is deleted")
		})
	}
}

// TestCommandsTestTheSandboxes proves that an open sandbox network shows
// without the --in-cluster flag, and at the end of an install.
func TestCommandsTestTheSandboxes(t *testing.T) {
	testHome(t)
	const open = "FAIL  sandbox isolation: a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443"
	networkPolicy := `{"advanced":{"networkPolicy":{"enabled":true}}}`
	release := append([]response{
		{match: "kubectl*logs nullify-sandbox-probe-*", out: "reached kubernetes-api-service 172.20.0.1:443\nprobe-done\n"},
		{match: "helm*get values*", out: networkPolicy},
		{match: "helm*get metadata*", out: deployed},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{}"}}`},
	}, sandboxProbeCluster...)
	tests := []struct {
		name      string
		args      []string
		responses []response
		want      string
	}{
		{name: "doctor", args: []string{"doctor"}, responses: []response{{match: "helm*list*", out: installed}}, want: open},
		{name: "doctor --no-pods", args: []string{"doctor", "--no-pods"}, responses: []response{{match: "helm*list*", out: installed}},
			want: "NOT CHECKED  sandbox isolation: --no-pods (fix: run doctor without --no-pods)"},
		{name: "doctor before the install", args: []string{"doctor", "--chart", "/chart", "-f", "/tmp/values.yaml"},
			responses: []response{{match: "helm*list*", out: "[]"}, {match: "helm*--dry-run=client*", out: plannedExternal}},
			want:      "NOT CHECKED  sandbox isolation: the release is not installed (fix: run doctor after the install)"},
		{name: "install", args: []string{"install", "--apply", "--chart", "/chart", "-f", "/tmp/values.yaml", "--skip-preflight"},
			responses: []response{{match: "helm*list*", out: "[]", next: installed},
				{match: "helm*--dry-run=client*", out: strings.Replace(plannedExternal, `"values":{`, `"values":{"advanced":{"networkPolicy":{"enabled":true}},`, 1)}},
			want: open},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, append(tt.responses, release...))
			root, out := commandRoot(t, append([]string{"--kube-context", "prod"}, tt.args...)...)

			require.ErrorIs(t, root.Execute(), ErrChecksFailed)

			require.Contains(t, out.String(), tt.want)
		})
	}
}

// TestSetupTestsTheSandboxes proves that the last step of setup starts the
// isolation test.
func TestSetupTestsTheSandboxes(t *testing.T) {
	testHome(t)
	fakeTools(t, append([]response{
		{match: "kubectl*logs nullify-sandbox-probe-*", out: "reached kubernetes-api-service 172.20.0.1:443\nprobe-done\n"},
		{match: "helm*get values*", out: `{"advanced":{"networkPolicy":{"enabled":true}}}`},
		{match: "helm*get metadata*", out: deployed},
		{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{}"}}`},
	}, sandboxProbeCluster...))
	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(&out)
	r := &setupRun{cmd: cmd, s: &settings{opts: Options{Network: unresolvedNetwork{}}}, a: &answers{}, k: testKube(), values: &chartValues{}, lic: &installLicenseFile{}}

	require.ErrorIs(t, r.doctorInstalled(t.Context()), ErrChecksFailed)

	require.Contains(t, out.String(), "a Pod with the labels of a sandbox reaches kubernetes-api-service 172.20.0.1:443")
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

	pod, err := sandboxProbePod("nullify", template, scheduling, "172.20.0.53:53", []sandboxProbeTarget{{"kubelet-a", "10.0.0.1", 10250}})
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
	require.Equal(t, "kubelet-a=10.0.0.1:10250", container["env"].([]any)[1].(map[string]any)["value"])

	_, err = sandboxProbePod("nullify", podTemplate{Spec: map[string]any{}}, scheduling, "", nil)
	require.ErrorIs(t, err, ErrReleaseMissing)
	_, err = sandboxSchedulingFrom(map[string]string{"NULLIFY_SANDBOX_NODE_SELECTOR": "{"})
	require.ErrorContains(t, err, "NULLIFY_SANDBOX_NODE_SELECTOR")
}

// TestSandboxProbeScript runs the script with a fake nc that connects to the
// hosts of OPEN only.
func TestSandboxProbeScript(t *testing.T) {
	bin := t.TempDir()
	for tool, body := range map[string]string{
		"nc":    `case " $OPEN " in *" $4:$5 "*) exit 0 ;; esac; exit 1`,
		"sleep": "exit 0",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+body+"\n"), 0o700))
	}
	tests := []struct{ name, open, want string }{
		{name: "isolated", open: "10.0.0.53:53", want: "probe-done\n"},
		{name: "reaches a kubelet", open: "10.0.0.53:53 10.0.0.1:10250", want: "reached kubelet-a 10.0.0.1:10250\nprobe-done\n"},
		{name: "no network", open: "", want: "no-network\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "sh", "-c", sandboxProbeScript)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OPEN="+tt.open,
				"CONTROL=10.0.0.53:53", "TARGETS=kubelet-a=10.0.0.1:10250 ssh-a=10.0.0.1:22")

			out, err := cmd.CombinedOutput()

			require.NoError(t, err)
			require.Equal(t, tt.want, string(out))
		})
	}
}
