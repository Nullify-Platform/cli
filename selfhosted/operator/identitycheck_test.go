package operator

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const identityManifest = `---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nullify-workload, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::123456789012:role/nullify"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nullify-import, annotations: {eks.amazonaws.com/role-arn: "arn:aws:iam::123456789012:role/nullify"}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nullify-dex}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: nullify-worker}
spec: {template: {metadata: {labels: {app.kubernetes.io/component: worker, nullify.io/workload: "true"}}, spec: {serviceAccountName: nullify-workload, imagePullSecrets: [{name: registry}]}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: nullify-dex}
spec: {template: {spec: {serviceAccountName: nullify-dex}}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: nullify-import}
spec: {jobTemplate: {spec: {template: {spec: {serviceAccountName: nullify-import}}}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: nullify-mirror, namespace: nullify-jobs}
spec: {template: {metadata: {labels: {nullify.io/eks-pod-identity: "true"}}, spec: {serviceAccountName: nullify-mirror}}}
`

func TestCloudAccounts(t *testing.T) {
	accounts, err := cloudAccounts(identityManifest, "nullify")

	require.NoError(t, err)
	require.Len(t, accounts, 3)
	require.Equal(t, "nullify-mirror", accounts[0].name)
	require.Equal(t, "nullify-jobs", accounts[0].namespace)
	require.Equal(t, "aws", accounts[0].cloud)
	require.Empty(t, accounts[0].role)
	require.Equal(t, "nullify-import", accounts[1].name)
	require.Equal(t, "nullify-workload", accounts[2].name)
	require.Equal(t, "arn:aws:iam::123456789012:role/nullify", accounts[2].role)
}

func TestCheckCloudIdentitiesStopsOnARefusal(t *testing.T) {
	setForTest(t, &policyWait, 0)
	const installed = `{"items":[{"metadata":{"name":"nullify-workload","annotations":{"eks.amazonaws.com/role-arn":"arn:aws:iam::123456789012:role/nullify"}}}]}`
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get serviceaccounts*metadata.name=nullify-workload*", out: installed},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*get serviceaccount nullify-workload*", out: "serviceaccount/nullify-workload"},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, out: `{"check":"cloud identity","status":"fail","detail":"the cloud refuses it: AccessDenied","fix":"apply the Terraform module of this release first"}`},
	})
	values := &chartValues{manifest: identityManifest}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	r := &report{out: new(strings.Builder)}

	checkCloudIdentities(t.Context(), testKube(), values, r)

	require.Len(t, r.results, 3)
	require.Equal(t, checkResult{check: "cloud identity nullify-mirror", status: statusNotChecked, detail: "its EKS Pod Identity association: the ServiceAccount does not exist yet", fix: "run doctor after the install"}, r.results[0])
	require.Equal(t, checkResult{check: "cloud identity nullify-import", status: statusFail, detail: "arn:aws:iam::123456789012:role/nullify: the cloud refuses it: AccessDenied", fix: "apply the Terraform module of this release first"}, r.results[1])
	require.Equal(t, statusFail, r.results[2].status)
	got := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, got, "delete serviceaccount/nullify-import")
	require.NotContains(t, got, "delete serviceaccount/nullify-workload", "an installed ServiceAccount stays")
}

func TestCheckCloudIdentitiesWithAnOlderImage(t *testing.T) {
	setForTest(t, &policyWait, 0)
	fakeToolsWithInput(t, []response{
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, out: `{"check":"config","status":"fail","detail":"-checks \"identity\": \"identity\" is not postgres or objectstore"}`},
	})
	values := &chartValues{manifest: identityManifest}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	r := &report{out: new(strings.Builder)}

	checkCloudIdentities(t.Context(), testKube(), values, r)

	require.Len(t, r.results, 3)
	for _, result := range r.results {
		require.Equal(t, statusNotChecked, result.status)
	}
	require.Contains(t, r.results[1].detail, olderIdentityImageDetail)
	require.Contains(t, r.results[2].detail, olderIdentityImageDetail)
}

func TestCheckCloudIdentitiesSurfacesRealProbeErrors(t *testing.T) {
	setForTest(t, &policyWait, 0)
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, stderr: "error: unable to upgrade connection: pod not found"},
	})
	values := &chartValues{manifest: identityManifest}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	r := &report{out: new(strings.Builder)}

	checkCloudIdentities(t.Context(), testKube(), values, r)

	require.Len(t, r.results, 3)
	for _, idx := range []int{1, 2} {
		require.Equal(t, statusNotChecked, r.results[idx].status)
		require.Contains(t, r.results[idx].detail, "unable to upgrade connection")
		require.NotContains(t, r.results[idx].detail, olderIdentityImageDetail)
	}
	execCount := 0
	for _, call := range loggedCalls(t, calls) {
		if strings.Contains(call, "k8s-preflight") {
			execCount++
		}
	}
	require.Equal(t, 2, execCount, "transient exec errors do not short-circuit remaining accounts")
}

func TestCheckCloudIdentitiesStopsAtAnImageThatTheNodesCannotPull(t *testing.T) {
	setForTest(t, &policyWait, 0)
	setForTest(t, &pullRefusedLimit, 0)
	setForTest(t, &pullNetworkLimit, 0)
	for _, tt := range []struct {
		name       string
		message    string
		unpulled   []string
		wantPods   int
		wantStatus []string
		want       string
	}{
		{name: "the DNS does not know the registry", message: "lookup registry.example.com: no such host", wantPods: 1,
			wantStatus: []string{statusNotChecked, statusFail, statusNotChecked}, want: "no such host"},
		{name: "a login that another workload does not use", message: "401 Unauthorized", wantPods: 2,
			wantStatus: []string{statusNotChecked, statusFail, statusFail}, want: "with the login of this namespace"},
		{name: "the preflight Pod could not pull it", unpulled: []string{everyPull},
			wantStatus: []string{statusNotChecked, statusNotChecked, statusNotChecked}, want: notPulledDetail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
				{match: "kubectl*wait*", exit: 1, stderr: "error: timed out waiting for the condition on pods/box"},
				{match: "kubectl*get pods*", out: `{"items":[{"metadata":{"name":"box"},"status":{"phase":"Pending","containerStatuses":[{"name":"toolbox","image":"registry.example.com/schema-runner:1","state":{"waiting":{"reason":"ErrImagePull","message":"` + tt.message + `"}}}]}}]}`},
			})
			values := &chartValues{manifest: identityManifest}
			values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
			r := &report{out: new(strings.Builder), unpulled: tt.unpulled}

			checkCloudIdentities(t.Context(), testKube(), values, r)

			var statuses []string
			for _, result := range r.results {
				statuses = append(statuses, result.status)
			}
			require.Equal(t, tt.wantStatus, statuses)
			require.Contains(t, r.results[1].detail, tt.want)
			require.Len(t, callsWith(t, calls, "delete pod nullify-identity-"), tt.wantPods)
		})
	}
}

// TestCheckCloudIdentitiesTriesEachLoginOnce has a namespace whose login works
// and one whose login the registry refuses.
func TestCheckCloudIdentitiesTriesEachLoginOnce(t *testing.T) {
	setForTest(t, &policyWait, 0)
	setForTest(t, &pullRefusedLimit, 0)
	setForTest(t, &toolboxStartLimit, 0)
	setForTest(t, &toolboxPullLimit, 0)
	var manifest strings.Builder
	for _, account := range []string{"nullify/a", "nullify/b", "refused/c", "refused/d", "refused/e", "third/f"} {
		namespace, name, _ := strings.Cut(account, "/")
		_, _ = fmt.Fprintf(&manifest, "---\nkind: ServiceAccount\nmetadata: {name: %s, namespace: %s, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: %s, namespace: %s}\nspec: {template: {spec: {serviceAccountName: %s}}}\n", name, namespace, name, namespace, name)
	}
	for _, message := range []string{"401 Unauthorized", "503 Service Unavailable"} {
		t.Run(message, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
				{match: "kubectl*--namespace refused*wait*", exit: 1, stderr: "error: timed out waiting for the condition on pods/box"},
				{match: "kubectl*--namespace refused*get pods*", out: `{"items":[{"metadata":{"name":"box"},"status":{"phase":"Pending","containerStatuses":[{"name":"toolbox","image":"registry.example.com/schema-runner:1","state":{"waiting":{"reason":"ErrImagePull","message":"` + message + `"}}}]}}]}`},
				{match: "kubectl*exec*k8s-preflight*", out: `{"check":"cloud identity","status":"pass","detail":"accepted"}`},
			})
			values := &chartValues{manifest: manifest.String()}
			values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
			r := &report{out: new(strings.Builder)}

			checkCloudIdentities(t.Context(), testKube(), values, r)

			statuses := map[string]int{}
			for _, result := range r.results {
				statuses[result.status]++
			}
			require.Equal(t, map[string]int{statusPass: 3, statusFail: 1, statusNotChecked: 2}, statuses)
			require.Len(t, callsWith(t, calls, "delete pod nullify-identity-"), 4)
		})
	}
}

// TestCheckCloudIdentitiesWaitsOnlyOnceForThePolicies has a wait that is longer
// than the time of the check, so the Pods run together or only the first starts.
func TestCheckCloudIdentitiesWaitsOnlyOnceForThePolicies(t *testing.T) {
	setForTest(t, &policyWait, time.Hour)
	var manifest strings.Builder
	for i := range identityPods {
		_, _ = fmt.Fprintf(&manifest, "---\nkind: ServiceAccount\nmetadata: {name: a%d, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: a%d}\nspec: {template: {spec: {serviceAccountName: a%d}}}\n", i, i, i)
	}
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*get networkpolicies*", out: `{"items":[{"metadata":{"name":"default-deny"}}]}`},
	})
	values := &chartValues{manifest: manifest.String()}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	checkCloudIdentities(ctx, testKube(), values, &report{out: new(strings.Builder)})

	require.Len(t, callsWith(t, calls, "get networkpolicies"), identityPods)
}

// TestCheckInstalledPodsProbesTheSandboxesAtTheSameTime has a wait that is longer
// than the time of the checks, so the identity checks use all of it.
func TestCheckInstalledPodsProbesTheSandboxesAtTheSameTime(t *testing.T) {
	setForTest(t, &policyWait, time.Hour)
	calls := fakeToolsWithInput(t, []response{
		{match: "helm*get manifest*", out: "kind: ServiceAccount\nmetadata: {name: nullify-workload, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: nullify-worker}\nspec: {template: {spec: {serviceAccountName: nullify-workload}}}\n"},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*get networkpolicies*", out: `{"items":[{"metadata":{"name":"default-deny"}}]}`},
	})
	values := &chartValues{}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	values.Advanced.NetworkPolicy.Enabled = true
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	checkInstalledPods(ctx, testKube(), values, true, &report{out: new(strings.Builder)})

	require.Len(t, callsWith(t, calls, "get networkpolicies"), 1)
	require.Len(t, callsWith(t, calls, "get service kubernetes"), 1)
}

func TestCheckInstalledPodsKeepsTheOrderOfItsRows(t *testing.T) {
	setForTest(t, &policyWait, 0)
	fakeToolsWithInput(t, []response{
		{match: "helm*get manifest*", out: "kind: ServiceAccount\nmetadata: {name: nullify-workload, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: nullify-worker}\nspec: {template: {spec: {serviceAccountName: nullify-workload}}}\n"},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", out: `{"check":"cloud identity","status":"pass","detail":"accepted"}`},
	})
	values := &chartValues{}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	for identities, want := range map[bool][]string{
		true:  {identityCheck + " nullify-workload", sandboxIsolationCheck, sandboxPortCheck},
		false: {sandboxIsolationCheck, sandboxPortCheck},
	} {
		r := &report{out: new(strings.Builder)}

		checkInstalledPods(t.Context(), testKube(), values, identities, r)

		var checks []string
		for _, result := range r.results {
			checks = append(checks, result.check)
		}
		require.Equal(t, want, checks)
	}
}

func TestCheckCloudIdentitiesKeepsTheOrderOfParallelPods(t *testing.T) {
	setForTest(t, &policyWait, 0)
	var manifest strings.Builder
	var want []checkResult
	for i := range 9 {
		account := fmt.Sprintf("nullify-%d", i)
		_, _ = fmt.Fprintf(&manifest, "---\nkind: ServiceAccount\nmetadata: {name: %s, annotations: {eks.amazonaws.com/role-arn: role-%d}}\n---\nkind: Deployment\nmetadata: {name: %s}\nspec: {template: {spec: {serviceAccountName: %s}}}\n", account, i, account, account)
		want = append(want, checkResult{check: identityCheck + " " + account, status: statusPass, detail: fmt.Sprintf("role-%d: accepted", i)})
	}
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", out: `{"check":"cloud identity","status":"pass","detail":"accepted"}`},
	})
	values := &chartValues{manifest: manifest.String()}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	r := &report{out: new(strings.Builder)}

	checkCloudIdentities(t.Context(), testKube(), values, r)

	require.Equal(t, want, r.results)
	require.Len(t, callsWith(t, calls, "delete pod nullify-identity-"), 9)
}

// TestCheckCloudIdentitiesWaitsForThePolicies has a wait that is longer than
// the time of the check, so a check that waits does not reach the cloud.
func TestCheckCloudIdentitiesWaitsForThePolicies(t *testing.T) {
	setForTest(t, &policyWait, time.Hour)
	const (
		account = `{"items":[{"metadata":{"name":"nullify-workload","annotations":{"eks.amazonaws.com/role-arn":"role"}}}]}`
		policy  = `{"items":[{"metadata":{"name":"default-deny"}}]}`
	)
	for _, tt := range []struct {
		name       string
		accounts   string
		policies   string
		limit      time.Duration
		wantChecks int
	}{
		{name: "an installed release with network policies", accounts: account, policies: policy, limit: 3 * time.Second},
		{name: "an installed release without network policies", accounts: account, policies: `{"items":[]}`, limit: time.Minute, wantChecks: 1},
		{name: "a new release in a namespace with a policy", accounts: `{"items":[]}`, policies: policy, limit: 3 * time.Second},
		{name: "a new release in a namespace without policies", accounts: `{"items":[]}`, policies: `{"items":[]}`, limit: time.Minute, wantChecks: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get serviceaccounts*", out: tt.accounts},
				{match: "kubectl*get networkpolicies*", out: tt.policies},
				{match: "kubectl*exec*k8s-preflight*", out: `{"check":"cloud identity","status":"pass","detail":"accepted"}`},
			})
			values := &chartValues{manifest: "kind: ServiceAccount\nmetadata: {name: nullify-workload, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: nullify-worker}\nspec: {template: {spec: {serviceAccountName: nullify-workload}}}\n"}
			values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
			ctx, cancel := context.WithTimeout(t.Context(), tt.limit)
			defer cancel()

			checkCloudIdentities(ctx, testKube(), values, &report{out: new(strings.Builder)})

			require.Len(t, callsWith(t, calls, "k8s-preflight"), tt.wantChecks)
		})
	}
}

func TestCheckCloudIdentitiesAsksASlowCloudAgain(t *testing.T) {
	setForTest(t, &policyWait, 0)
	const (
		pass   = `{"check":"cloud identity","status":"pass","detail":"accepted"}`
		silent = `{"check":"cloud identity","status":"warn","detail":"no answer from the cloud"}`
		refuse = `{"check":"cloud identity","status":"fail","detail":"the cloud refuses it"}`
	)
	for _, tt := range []struct {
		name, first, second string
		wantStatus          string
		wantChecks          int
	}{
		{name: "an answer", first: pass, second: refuse, wantStatus: statusPass, wantChecks: 1},
		{name: "an answer to the second try", first: silent, second: pass, wantStatus: statusPass, wantChecks: 2},
		{name: "a refusal of the second try", first: silent, second: refuse, wantStatus: statusFail, wantChecks: 2},
		{name: "no answer at all", first: silent, second: silent, wantStatus: statusWarn, wantChecks: 2},
		{name: "a second try that does not run", first: silent, second: "error: the connection was lost", wantStatus: statusWarn, wantChecks: 2},
		{name: "a refusal", first: refuse, second: pass, wantStatus: statusFail, wantChecks: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeToolsWithInput(t, []response{
				{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
				{match: "kubectl*exec*k8s-preflight*", out: tt.first, next: tt.second},
			})
			values := &chartValues{manifest: "kind: ServiceAccount\nmetadata: {name: nullify-workload, annotations: {eks.amazonaws.com/role-arn: role}}\n---\nkind: Deployment\nmetadata: {name: nullify-worker}\nspec: {template: {spec: {serviceAccountName: nullify-workload}}}\n"}
			values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
			r := &report{out: new(strings.Builder)}

			checkCloudIdentities(t.Context(), testKube(), values, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Len(t, callsWith(t, calls, "k8s-preflight"), tt.wantChecks)
		})
	}
}

func TestLimitPodChecksFailsWhenTheTimeEnds(t *testing.T) {
	setForTest(t, &podChecksLimit, time.Millisecond)
	r := &report{out: new(strings.Builder)}

	limitPodChecks(t.Context(), r, func(ctx context.Context) { <-ctx.Done() })

	require.ErrorIs(t, r.result(), ErrChecksFailed)
}

func TestCheckTerraformModule(t *testing.T) {
	for _, tt := range []struct {
		name, used, role, needed string
		want                     []string
	}{
		{name: "no module"},
		{name: "a cloud identity without a module revision", role: "arn:aws:iam::000000000000:role/nullify", want: []string{statusWarn}},
		{name: "a module that the release does not have", used: "other-0123456789ab"},
		{name: "the module of the release", used: "eks-0123456789ab", want: []string{statusPass}},
		{name: "a module without what the release needs", used: "eks-ba9876543210", needed: "eks", want: []string{statusFail}},
		{name: "no revision, and the release needs the module", needed: "eks", want: []string{statusFail}},
		{name: "resources without a module", used: "none", role: "arn:aws:iam::000000000000:role/nullify"},
		{name: "an older module", used: "eks-ba9876543210", want: []string{statusWarn}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{}
			values.Advanced.Install.TerraformModule = tt.used
			values.Advanced.WorkloadIdentity.AWS.RoleArn = tt.role
			values.facts.TerraformModuleNeeded.Module = tt.needed
			values.facts.TerraformModules = map[string]string{"eks": "eks-0123456789ab"}
			r := &report{out: new(strings.Builder)}

			checkTerraformModule(t.Context(), testKube(), values, r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.status)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestIdentityProbeManifestNetworkLabels(t *testing.T) {
	values := &chartValues{}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	values.facts.Blob.Region = "us-east-1"

	makeAccount := func(ns, name string, labels map[string]string) cloudAccount {
		account := cloudAccount{namespace: ns, name: name, cloud: "aws"}
		account.template.Metadata.Labels = labels
		return account
	}

	tests := []struct {
		name        string
		account     cloudAccount
		wantHasWork bool
	}{
		{
			name: "self-policed tenant-retention gets workload egress label",
			account: makeAccount("nullify", "nullify-tenant-retention", map[string]string{
				"app.kubernetes.io/name":      "nullify",
				"app.kubernetes.io/instance":  "nullify",
				"app.kubernetes.io/component": "tenant-retention",
			}),
			wantHasWork: true,
		},
		{
			name: "self-policed usage-report preserves pod identity label and gets workload egress label",
			account: makeAccount("nullify", "nullify-usage-report", map[string]string{
				"app.kubernetes.io/name":      "nullify",
				"app.kubernetes.io/instance":  "nullify",
				"app.kubernetes.io/component": "usage-report",
				"nullify.io/eks-pod-identity": "true",
				"nullify.io/temporal-client":  "true",
			}),
			wantHasWork: true,
		},
		{
			name: "ai-gateway keeps its own selector without workload label",
			account: makeAccount("nullify", "nullify-ai-gateway", map[string]string{
				"app.kubernetes.io/name":      "nullify-ai-gateway",
				"app.kubernetes.io/instance":  "nullify",
				"app.kubernetes.io/component": "ai-gateway",
			}),
			wantHasWork: false,
		},
		{
			name: "jobs-namespace task account does not get release workload label",
			account: makeAccount("nullify-jobs", "nullify-job", map[string]string{
				"app.kubernetes.io/name":      "nullify",
				"app.kubernetes.io/instance":  "nullify",
				"app.kubernetes.io/component": "job",
				"nullify.io/job-class":        "task",
			}),
			wantHasWork: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifest, err := identityProbeManifest("nullify", tt.account, values, true)
			require.NoError(t, err)

			meta := manifest["metadata"].(map[string]any)
			labels := meta["labels"].(map[string]string)
			require.Equal(t, "toolbox", labels["app.kubernetes.io/component"])

			got, ok := labels["nullify.io/workload"]
			require.Equal(t, tt.wantHasWork, ok)
			if tt.wantHasWork {
				require.Equal(t, "true", got)
			}
			for k, v := range tt.account.template.Metadata.Labels {
				if k == "app.kubernetes.io/component" {
					continue
				}
				require.Equal(t, v, labels[k])
			}
		})
	}
}

// TestIdentityProbeReachesTheCloudLikeItsWorkload reads the proxy and the
// private CAs from where the workload has them: its own env, or the ConfigMap of
// the release.
func TestIdentityProbeReachesTheCloudLikeItsWorkload(t *testing.T) {
	const manifest = `---
kind: ServiceAccount
metadata: {name: nullify-api, annotations: {eks.amazonaws.com/role-arn: role}}
---
kind: ConfigMap
metadata: {name: nullify-config}
data: {HTTP_PROXY: "http://proxy:3128", HTTPS_PROXY: "http://proxy:3128", NO_PROXY: .svc, OTHER: x}
---
kind: Deployment
metadata: {name: nullify-api}
spec: {template: {spec: {serviceAccountName: nullify-api, containers: [%s], volumes: [%s]}}}
`
	cloud := map[string]any{"name": "PREFLIGHT_CLOUD", "value": "aws"}
	ref := func(key string) any {
		return map[string]any{"name": key, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "nullify-config", "key": key, "optional": true}}}
	}
	for _, tt := range []struct {
		name, container, volumes string
		installed                bool
		want                     []any
		wantVolumes, wantMounts  any
	}{
		{name: "the ConfigMap of an installed release", container: "{envFrom: [{configMapRef: {name: nullify-config}}]}", installed: true,
			want: []any{cloud, ref("HTTPS_PROXY"), ref("NO_PROXY"), ref("SSL_CERT_DIR")}},
		{name: "the ConfigMap of a release that is not installed", container: "{envFrom: [{secretRef: {name: s}}, {configMapRef: {name: nullify-config}}]}",
			want: []any{cloud, map[string]any{"name": "HTTPS_PROXY", "value": "http://proxy:3128"}, map[string]any{"name": "NO_PROXY", "value": ".svc"}}},
		{name: "its own env", container: `{env: [{name: A, value: b}, {name: HTTPS_PROXY, value: "http://own:1"}]}`, installed: true,
			want: []any{cloud, map[string]any{"name": "HTTPS_PROXY", "value": "http://own:1"}}},
		{name: "private CAs", container: "{env: [{name: SSL_CERT_DIR, value: /ca}], volumeMounts: [{name: tmp, mountPath: /tmp}, {name: trust, mountPath: /ca, readOnly: true}]}",
			volumes: "{name: tmp, emptyDir: {}}, {name: trust, projected: {sources: [{configMap: {name: nullify-trust}}]}}", installed: true,
			want:        []any{cloud, map[string]any{"name": "SSL_CERT_DIR", "value": "/ca"}},
			wantVolumes: []any{map[string]any{"name": "trust", "projected": map[string]any{"sources": []any{map[string]any{"configMap": map[string]any{"name": "nullify-trust", "optional": true}}}}}},
			wantMounts:  []any{map[string]any{"name": "trust", "mountPath": "/ca", "readOnly": true}}},
		{name: "a direct connection", container: "{name: broker}", installed: true, want: []any{cloud}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			accounts, err := cloudAccounts(fmt.Sprintf(manifest, tt.container, tt.volumes), "nullify")
			require.NoError(t, err)
			require.Len(t, accounts, 1)
			values := &chartValues{}
			values.facts.SchemaRunnerImage = "schema-runner"

			pod, err := identityProbeManifest("nullify", accounts[0], values, tt.installed)

			require.NoError(t, err)
			spec := pod["spec"].(map[string]any)
			container := spec["containers"].([]any)[0].(map[string]any)
			require.Equal(t, tt.want, container["env"])
			require.Equal(t, tt.wantVolumes, spec["volumes"])
			require.Equal(t, tt.wantMounts, container["volumeMounts"])
		})
	}
}
