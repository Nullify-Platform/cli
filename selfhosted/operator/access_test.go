package operator

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// refusedRead is the refusal of the API server for a read of resource.
func refusedRead(resource, place string) string {
	return fmt.Sprintf(`Error from server (Forbidden): %s is forbidden: User "viewer" cannot list resource "%s" in API group "" %s`, resource, resource, place)
}

func TestChecksWithoutARightToRead(t *testing.T) {
	const cluster = "at the cluster scope"
	const volume = "kind: PersistentVolumeClaim\nmetadata: {name: data}\nspec: {resources: {requests: {storage: 1Gi}}}\n"
	private := &chartValues{}
	private.Advanced.SCM.BitbucketDataCenter.PrivateCIDRs = []string{"10.9.0.0/24"}
	fixedDNS := &chartValues{}
	fixedDNS.Advanced.Sandbox.DNS.ClusterIP = "10.0.0.53"
	runtime := &chartValues{}
	runtime.Advanced.Jobs.RuntimeClassName = "gvisor"
	issuer := &chartValues{}
	issuer.TLS.Mode, issuer.TLS.CertManagerIssuer = "certManager", "letsencrypt"
	planned := &chartValues{manifest: volume}
	for _, tt := range []struct {
		name     string
		values   *chartValues
		run      func(context.Context, *kube, *chartValues, *report)
		response response
		status   string
		detail   string
	}{
		{name: "the namespace", run: func(ctx context.Context, k *kube, _ *chartValues, r *report) { checkNamespace(ctx, k, r) },
			response: response{match: "kubectl*get namespace *", stderr: refusedRead("namespaces", cluster)}, status: statusNotChecked, detail: "your account may not list namespaces"},
		{name: "the network plugin", values: &chartValues{}, run: checkCNI,
			response: response{match: "kubectl*get pods *", stderr: refusedRead("pods", cluster)}, status: statusNotChecked, detail: "your account may not list pods"},
		{name: "the sandbox resolver", values: fixedDNS, run: checkSandboxDNS,
			response: response{match: "kubectl*get services *", stderr: refusedRead("services", cluster)}, status: statusNotChecked, detail: "your account may not list services"},
		{name: "the private ranges", values: private, run: checkSCMPrivateRanges,
			response: response{match: "kubectl*get services *", stderr: refusedRead("services", cluster)}, status: statusNotChecked, detail: "your account may not list services"},
		{name: "the storage classes", values: planned, run: checkStorage,
			response: response{match: "kubectl*get storageclasses *", stderr: refusedRead("storageclasses", cluster)}, status: statusNotChecked, detail: "your account may not list storageclasses"},
		{name: "the runtime classes", values: runtime, run: checkRuntimeClasses,
			response: response{match: "kubectl*get runtimeclass *", stderr: refusedRead("runtimeclasses", cluster)}, status: statusNotChecked, detail: "your account may not list runtimeclasses"},
		{name: "the issuer", values: issuer, run: checkIngress,
			response: response{match: "kubectl*get clusterissuer*", stderr: refusedRead("clusterissuers", cluster)}, status: statusNotChecked, detail: "your account may not list clusterissuers"},
		{name: "a Secret of the release", run: func(ctx context.Context, k *kube, _ *chartValues, r *report) {
			exists(ctx, k, r, "github.existingSecret", "secret", "nullify-github", true)
		},
			response: response{match: "kubectl*get secret *", stderr: refusedRead("secrets", `in the namespace "nullify"`)}, status: statusFail, detail: "Forbidden"},
		{name: "a fault that is not a right", values: planned, run: checkStorage,
			response: response{match: "kubectl*get storageclasses *", stderr: "the server is currently unable to handle the request"}, status: statusFail, detail: "unable to handle"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.response.exit = 1
			fakeTools(t, []response{tt.response})
			r := &report{out: io.Discard}

			tt.run(t.Context(), testKube(), tt.values, r)

			i := slices.IndexFunc(r.results, func(result checkResult) bool { return strings.Contains(result.detail, tt.detail) })
			require.GreaterOrEqual(t, i, 0, "%+v", r.results)
			require.Equal(t, tt.status, r.results[i].status)
		})
	}
}

const testClusterObjects = `apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata: {name: nullify.nullify.jobs}
---
apiVersion: v1
kind: Service
metadata: {name: nullify-api}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: nullify-metrics}
rules: [{apiGroups: [""], resources: [nodes/metrics], verbs: [get]}]
`

func TestCheckClusterRights(t *testing.T) {
	for _, tt := range []struct {
		name   string
		answer response
		status string
		detail string
	}{
		{name: "an account that manages the cluster", answer: response{out: "yes\n"}, status: statusPass, detail: "can write"},
		{name: "an account of one namespace", answer: response{exit: 1, out: "no\n"}, status: statusFail, detail: "may not create priorityclasses, clusterroles"},
		{name: "a cluster that does not answer", answer: response{exit: 1, stderr: "Unable to connect to the server"}, status: statusNotChecked, detail: "Unable to connect"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.answer.match = "kubectl*auth can-i create *"
			fakeTools(t, []response{tt.answer})
			r := &report{out: io.Discard}

			checkClusterRights(t.Context(), testKube(), &chartValues{manifest: testClusterObjects}, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.detail)
		})
	}
}

func TestUpgradeRightsHoldWhatTheChartWrites(t *testing.T) {
	writes, err := clusterWriteRules(testClusterObjects)
	require.NoError(t, err)
	granted, err := grantedRules(testClusterObjects)
	require.NoError(t, err)

	objects := accessPlan{level: "upgrade", role: "nullify-upgrade", namespaces: []string{"nullify", "nullify-jobs"}, rules: writes, granted: granted, account: [2]string{"ci", "deploy"}}.objects()

	require.Len(t, objects, 2)
	require.Equal(t, []rbacRule{
		{APIGroups: []string{"scheduling.k8s.io"}, Resources: []string{"priorityclasses"}, Verbs: writeClusterVerbs},
		{APIGroups: []string{rbacGroup}, Resources: []string{"clusterroles"}, Verbs: writeClusterVerbs},
		{APIGroups: []string{""}, Resources: []string{"nodes/metrics"}, Verbs: []string{"get"}},
	}, objects[0].Rules)
	require.Equal(t, []accessRef{{Kind: "ServiceAccount", Name: "deploy", Namespace: "ci"}}, objects[1].Subjects)
}

func TestAccessRights(t *testing.T) {
	refused := response{match: "kubectl*auth can-i list secrets --namespace nullify *", exit: 1, out: "no\n"}
	for _, tt := range []struct {
		name    string
		args    []string
		want    []string
		wantErr error
	}{
		{name: "the roles of health", args: []string{"--for", "health"}, want: []string{"kind: Role\n", "namespace: nullify\n", "namespace: nullify-jobs\n", "kind: ClusterRole\n"}},
		{name: "the bindings", args: []string{"--service-account", "ci/check"}, want: []string{"kind: RoleBinding\n", "kind: ClusterRoleBinding\n", "storageclasses"}},
		{name: "a right that is missing", args: []string{"--for", "health", "--service-account", "ci/check", "--check"}, want: []string{"may not list"}, wantErr: ErrChecksFailed},
		{name: "a level that does not exist", args: []string{"--for", "everything"}, wantErr: ErrInvalidOption},
		{name: "a name without a namespace", args: []string{"--service-account", "check"}, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeTools(t, []response{refused})

			stdout, _, err := runSelfhosted(t, Options{}, append([]string{"access", "rights", "--kube-context", "prod", "--output", "text"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			for _, text := range tt.want {
				require.Contains(t, stdout, text)
			}
		})
	}
}

// kubectlRead is what a kubectl get call reads.
type kubectlRead struct {
	resources []string
	namespace string
}

// readOf returns what a logged call reads, and false for every other call.
func readOf(call string) (kubectlRead, bool) {
	words := strings.Fields(call)
	get := slices.Index(words, "get")
	if words[0] != "kubectl" || get < 0 || get+1 == len(words) || words[get+1] == "--raw" {
		return kubectlRead{}, false
	}
	read := kubectlRead{resources: strings.Split(words[get+1], ",")}
	if i := slices.Index(words, "--namespace"); i >= 0 && !slices.Contains(words, "--all-namespaces") {
		read.namespace = words[i+1]
	}
	return read, true
}

// allowsRead reports whether the plan lets an account read the resource, as
// kubectl names it, in the namespace or in the whole cluster.
func (p accessPlan) allowsRead(resource, namespace string) bool {
	kind, group, grouped := strings.Cut(resource, ".")
	kind = firstNonEmpty(map[string]string{"ingress": "ingresses", "networkpolicy": "networkpolicies", "ingressclass": "ingressclasses", "runtimeclass": "runtimeclasses", "crd": "customresourcedefinitions"}[kind], kind)
	return slices.ContainsFunc(p.rules, func(rule accessRule) bool {
		place := rule.scope == scopeCluster || slices.Contains(p.scopeNamespaces(rule.scope), namespace)
		return place && (!grouped || group == rule.group) && slices.Contains(rule.verbs, "get") &&
			slices.ContainsFunc(rule.resources, func(allowed string) bool { return allowed == kind || allowed == kind+"s" })
	})
}

func TestDoctorReadsOnlyWhatItsRightsAllow(t *testing.T) {
	// The tool that made a release from Git is only a name in a fix.
	optional := []string{"applications.argoproj.io", "helmreleases.helm.toolkit.fluxcd.io"}
	values := map[string]any{"domain": "a.example", "platform": "eks", "tls": map[string]any{"mode": "certManager", "certManagerIssuer": "letsencrypt"},
		"advanced": map[string]any{"networkPolicy": map[string]any{"enabled": true, "kubeAPICIDRs": []string{"10.0.0.1/32"}}, "sandbox": map[string]any{"dns": map[string]any{"clusterIP": "10.0.0.53"}}}}
	plan := accessPlan{namespaces: []string{"nullify", "nullify-jobs", "nullify-recipe-sandbox"}, rules: levelRules("doctor")}
	testHome(t)
	calls := fakeTools(t, append(renderedRelease(t, values),
		response{match: "kubectl*version*", out: `{"serverVersion":{"major":"1","minor":"33","gitVersion":"v1.33.1"}}`}))

	_, _, err := runSelfhosted(t, Options{}, "doctor", "--no-pods", "--kube-context", "prod", "--output", "text")
	require.ErrorIs(t, err, ErrChecksFailed)

	var refused []string
	reads := 0
	for _, call := range loggedCalls(t, calls) {
		read, _ := readOf(call)
		for _, resource := range read.resources {
			reads++
			if !slices.Contains(optional, resource) && !plan.allowsRead(resource, read.namespace) {
				refused = append(refused, call)
			}
		}
	}
	require.Greater(t, reads, 15)
	require.Empty(t, refused)
}

func TestNetworkAllowlistCommand(t *testing.T) {
	const listed = ResultPrefix + `{"tenantId":"GitHub-42","cidrs":["10.0.0.0/8"],"cleared":false}`
	const cleared = ResultPrefix + `{"tenantId":"GitHub-42","cidrs":["10.0.0.0/8"],"cleared":true}`
	for _, tt := range []struct {
		name   string
		args   []string
		result string
		runs   string
		want   string
	}{
		{name: "show", args: []string{"show"}, result: listed, runs: `"show","--tenant","GitHub-42"`, want: "GitHub-42 admits 10.0.0.0/8"},
		{name: "clear without apply", args: []string{"clear"}, result: listed, runs: `"show","--tenant","GitHub-42"`, want: "Preview only"},
		{name: "clear", args: []string{"clear", "--apply"}, result: cleared, runs: `"clear","--tenant","GitHub-42"`, want: "every network can open the organization"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			calls := fakeTools(t, []response{
				{match: "helm*list*", out: "[]"},
				{match: "kubectl*get deployment nullify-api -o json", out: apiDeployment},
				{match: "kubectl*get job * -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
				{match: "kubectl*logs job/*", out: tt.result + "\n"},
			})

			stdout, _, err := runSelfhosted(t, Options{}, append(append([]string{"access", "network-allowlist"}, tt.args...), "--tenant", "GitHub-42", "--kube-context", "prod", "--output", "text")...)

			require.NoError(t, err)
			require.Contains(t, stdout, tt.want)
			require.Contains(t, string(allInput(t, filepath.Dir(calls))), tt.runs)
		})
	}
}
