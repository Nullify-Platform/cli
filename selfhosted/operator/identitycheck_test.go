package operator

import (
	"strings"
	"testing"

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
	require.Equal(t, checkResult{check: "cloud identity nullify-mirror", status: statusSkip, detail: "its EKS Pod Identity association: not checked: the ServiceAccount does not exist yet", fix: "run doctor after the install"}, r.results[0])
	require.Equal(t, checkResult{check: "cloud identity nullify-import", status: statusFail, detail: "arn:aws:iam::123456789012:role/nullify: the cloud refuses it: AccessDenied", fix: "apply the Terraform module of this release first"}, r.results[1])
	require.Equal(t, statusFail, r.results[2].status)
	got := strings.Join(loggedCalls(t, calls), "\n")
	require.Contains(t, got, "delete serviceaccount/nullify-import")
	require.NotContains(t, got, "delete serviceaccount/nullify-workload", "an installed ServiceAccount stays")
}

func TestCheckCloudIdentitiesWithAnOlderImage(t *testing.T) {
	fakeTools(t, []response{
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", exit: 1, out: `{"check":"config","status":"fail","detail":"-checks \"identity\": \"identity\" is not postgres or objectstore"}`},
	})
	values := &chartValues{manifest: identityManifest}
	values.facts.SchemaRunnerImage = "registry.example.com/schema-runner:1"
	r := &report{out: new(strings.Builder)}

	checkCloudIdentities(t.Context(), testKube(), values, r)

	for _, result := range r.results {
		require.Equal(t, statusSkip, result.status)
		require.Contains(t, result.detail, "not checked")
	}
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

			checkTerraformModule(values, r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.status)
			}
			require.Equal(t, tt.want, got)
		})
	}
}
