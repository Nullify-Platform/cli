package operator

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const preflightHooks = `---
apiVersion: v1
kind: ServiceAccount
metadata: {name: nullify-preflight, annotations: {eks.amazonaws.com/role-arn: role}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: nullify-hook-trust}
data: {ca-bundle.pem: planned-ca}
---
apiVersion: batch/v1
kind: Job
metadata: {name: nullify-preflight}
spec:
  template:
    metadata: {labels: {app.kubernetes.io/component: preflight}}
    spec:
      serviceAccountName: nullify-preflight
      imagePullSecrets: [{name: nullify-registry}]
      containers:
        - name: preflight
          image: schema-runner
          command: [/usr/local/bin/k8s-preflight, -phase, install, -format, text, -checks, "postgres,connectors,datastore"]
          env: [{name: PREFLIGHT_POSTGRES_URL, value: postgres://owner@db/postgres}]
      volumes:
        - {name: postgres-passwords, secret: {secretName: db-passwords}}
        - {name: trust, projected: {sources: [{configMap: {name: nullify-hook-trust}}]}}
        - {name: extra, secret: {secretName: not-needed, optional: true}}
`

func externalDatabase() *chartValues {
	values := &chartValues{hooks: preflightHooks}
	values.PostgreSQL.Mode = "external"
	return values
}

func TestCheckPlannedPreflightRunsThePreflightOfTheChart(t *testing.T) {
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get secret*", out: "secret/found"},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
		{match: "kubectl*exec*k8s-preflight*", out: `{"check":"postgres.extension.vector","status":"fail","detail":"available (0.8.2), not created","fix":"as a superuser, run in database nullify: CREATE EXTENSION IF NOT EXISTS vector;"}`, exit: 1},
	})
	r := &report{out: new(strings.Builder)}

	checkPlannedPreflight(t.Context(), testKube(), externalDatabase(), true, r)

	require.Equal(t, []checkResult{{check: "postgres.extension.vector", status: statusFail, detail: "available (0.8.2), not created",
		fix: "as a superuser, run in database nullify: CREATE EXTENSION IF NOT EXISTS vector;"}}, r.results)
	got := strings.Join(loggedCalls(t, calls), "\n")
	pod, _, _, err := plannedPreflight(preflightHooks, "nullify")
	require.NoError(t, err)
	require.NotNil(t, namedContainer(pod["spec"].(map[string]any), "containers", toolboxContainer))
	require.Contains(t, got, "-c "+toolboxContainer+" -- /usr/local/bin/k8s-preflight")
	require.Contains(t, got, "-phase install -format json -checks postgres,connectors,datastore")
	require.NotContains(t, got, "configmap", "the Pod carries the CA bundle itself")
	require.Contains(t, got, "delete serviceaccount/nullify-preflight")
}

func TestCheckPlannedPreflightSaysWhatItDidNotCheck(t *testing.T) {
	tests := []struct {
		name   string
		change func(*chartValues)
		want   string
	}{
		{name: "a missing Secret", change: func(*chartValues) {}, want: "needs secret/nullify-registry, secret/db-passwords, which does not exist yet"},
		{name: "no preflight in the chart", change: func(v *chartValues) { v.hooks = "" }, want: "turn the preflight of the chart off"},
		{name: "no preflight in the chart and the internal database", change: func(v *chartValues) { v.hooks, v.PostgreSQL.Mode = "", "internal" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`}})
			values := externalDatabase()
			tt.change(values)
			r := &report{out: new(strings.Builder)}

			checkPlannedPreflight(t.Context(), testKube(), values, true, r)

			requireNoWrites(t, calls)
			if tt.want == "" {
				require.Empty(t, r.results)
				return
			}
			require.Len(t, r.results, 1)
			require.Equal(t, statusNotChecked, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.want)
		})
	}
}

func TestSelfContainedPreflightCarriesThePlannedCABundle(t *testing.T) {
	pod, _, accounts, err := selfContainedPreflight(preflightHooks, "nullify")

	require.NoError(t, err)
	require.Contains(t, accounts, "serviceaccount/nullify-preflight")
	require.NotContains(t, podReferences(pod["spec"].(map[string]any)), "configmap/nullify-hook-trust")
	require.Equal(t, map[string]any{"nullify.io/hook-file-0": "planned-ca"}, pod["metadata"].(map[string]any)["annotations"])
	data, err := json.Marshal(pod["spec"])
	require.NoError(t, err)
	require.Contains(t, string(data), `{"downwardAPI":{"items":[{"fieldRef":{"fieldPath":"metadata.annotations['nullify.io/hook-file-0']"},"path":"ca-bundle.pem"}]}}`)

	large := strings.Replace(preflightHooks, "planned-ca", strings.Repeat("a", maxInlineBytes+1), 1)
	_, _, _, err = selfContainedPreflight(large, "nullify")
	require.ErrorIs(t, err, errHookFilesTooLarge)

	_, _, objects, err := plannedPreflight(large, "nullify")
	require.NoError(t, err, "a restore makes the objects of the Pod, so it takes a CA bundle of any size")
	require.Contains(t, objects, "configmap/nullify-hook-trust")
}

func TestCheckPlannedPreflightWithAnInstalledServiceAccount(t *testing.T) {
	installed := func(role string) string {
		return `{"items":[{"metadata":{"name":"nullify-preflight","annotations":{"helm.sh/hook":"pre-upgrade","eks.amazonaws.com/role-arn":"` + role + `"}}}]}`
	}
	for _, tt := range []struct {
		name, role, want string
	}{
		{name: "the same role", role: "role", want: statusPass},
		{name: "the upgrade changes the role", role: "old-role", want: statusNotChecked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := fakeTools(t, []response{
				{match: "kubectl*get secret*", out: "secret/found"},
				{match: "kubectl*get serviceaccounts*", out: installed(tt.role)},
				{match: "kubectl*get serviceaccount *", out: "serviceaccount/nullify-preflight"},
				{match: "kubectl*exec*k8s-preflight*", out: `{"check":"postgres.version","status":"pass","detail":"17.11"}`},
			})
			r := &report{out: new(strings.Builder)}

			checkPlannedPreflight(t.Context(), testKube(), externalDatabase(), true, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
			require.NotContains(t, strings.Join(loggedCalls(t, calls), "\n"), "delete serviceaccount")
			if tt.want == statusNotChecked {
				requireNoWrites(t, calls)
			}
		})
	}
}

func TestCheckPlannedPreflightWithoutTheRightToCreatePods(t *testing.T) {
	const refusal = `Error from server (Forbidden): error when creating "STDIN": pods is forbidden: User "viewer" cannot create resource "pods" in API group "" in the namespace "nullify"`
	const quota = `Error from server (Forbidden): error when creating "STDIN": pods "nullify-preflight-1" is forbidden: exceeded quota: pods`
	for _, tt := range []struct {
		name, match, stderr, want string
	}{
		{name: "create", match: "kubectl*apply*", stderr: refusal, want: statusNotChecked},
		{name: "exec", match: "kubectl*exec*", stderr: strings.Replace(refusal, "pods is", "pods/exec is", 1), want: statusNotChecked},
		{name: "a quota refuses the hook of the upgrade too", match: "kubectl*apply*", stderr: quota, want: statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret*", out: "secret/found"},
				{match: "kubectl*get serviceaccounts*", out: `{"items":[{"metadata":{"name":"nullify-preflight","annotations":{"eks.amazonaws.com/role-arn":"role"}}}]}`},
				{match: "kubectl*get serviceaccount *", out: "serviceaccount/nullify-preflight"},
				{match: tt.match, exit: 1, stderr: tt.stderr},
			})
			out := new(strings.Builder)
			r := &report{out: out}

			checkPlannedPreflight(t.Context(), testKube(), externalDatabase(), true, r)
			unchecked := r.printNotChecked("upgrade")

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
			if tt.want == statusFail {
				require.Zero(t, unchecked)
				return
			}
			require.Equal(t, 1, unchecked)
			require.NoError(t, r.result())
			require.Contains(t, out.String(), "NOT CHECKED. These checks did not run, so the upgrade can still fail on them:\n  chart preflight: ")
			require.Contains(t, out.String(), "what you can do: run it as a kubeconfig user that can create")
		})
	}
}

func TestUpgradePlanRemovesThePodAfterAnInterruption(t *testing.T) {
	interruptNow(t)
	calls := fakeTools(t, []response{
		{match: "kubectl*get secret*", out: "secret/found"},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
	})
	ctx, stop := interruptible(t.Context())
	defer stop()
	<-ctx.Done()

	_, err := startPod(ctx, testKube(), map[string]any{"metadata": map[string]any{"name": "nullify-preflight-a1b2c3"}})

	require.Error(t, err)
	require.ErrorIs(t, interruption(ctx), ErrInterrupted)
	require.Contains(t, strings.Join(loggedCalls(t, calls), "\n"), "delete pod nullify-preflight-a1b2c3")
}

func TestDatabaseResultsOfAnOlderImage(t *testing.T) {
	old := []checkResult{{check: "postgres.extensions", status: statusPass}}

	got := databaseResults(old)

	require.Len(t, got, 2)
	require.Equal(t, statusNotChecked, got[1].status)
	require.Len(t, databaseResults([]checkResult{{check: "postgres.extension.vector", status: statusPass}}), 1)
}

func TestPreflightCommand(t *testing.T) {
	hook := func(checks string) []string {
		return []string{"k8s-preflight", "-phase", "install", "-format", "text", "-checks", checks}
	}

	require.Equal(t, []string{"k8s-preflight", "-phase", "install", "-format", "json", "-checks", "postgres,later,datastore"}, preflightCommand(hook("postgres,later,datastore"), true))
	require.Equal(t, []string{"k8s-preflight", "-phase", "install", "-format", "json", "-checks", "postgres"}, preflightCommand(hook("postgres,datastore"), false))
	require.Empty(t, preflightCommand(hook("datastore"), false))
	require.Equal(t, []string{"k8s-preflight", "-format", "json"}, preflightCommand([]string{"k8s-preflight"}, false))
}

func TestCheckPlannedPreflightWithAMissingPostgresCertificate(t *testing.T) {
	for _, tt := range []struct {
		name, mode, secret, want string
	}{
		{name: "secrets init makes it later", mode: "auto", want: statusPass},
		{name: "the Secret exists without its CA", mode: "auto", secret: `{"metadata":{"name":"nullify-postgresql-tls"},"data":{}}`, want: statusFail},
		{name: "migrations as a hook", mode: "hook", want: statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, []response{
				{match: "kubectl*get secret nullify-postgresql-tls*", out: tt.secret},
				{match: "kubectl*get secret*", out: "secret/found"},
				{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
				{match: "kubectl*exec*k8s-preflight*", out: `{"check":"datastore.postgresTLS","status":"fail","detail":"the Secret does not exist","fix":"run nullify selfhosted secrets init"}`, exit: 1},
			})
			values := externalDatabase()
			values.PostgreSQL.Mode, values.PostgreSQL.Internal.TLS.Enabled = "internal", true
			values.Advanced.Migrations.Mode = tt.mode
			r := &report{out: new(strings.Builder)}

			checkPlannedPreflight(t.Context(), testKube(), values, true, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

// TestCheckPlannedPreflightRunsUnderThePlannedPolicies runs the check with new
// values that change the egress, on an installed release and before an install.
func TestCheckPlannedPreflightRunsUnderThePlannedPolicies(t *testing.T) {
	const manifest = `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-workload-egress}
spec:
  podSelector:
    matchLabels: {app.kubernetes.io/instance: nullify, nullify.io/workload: "true"}
    matchExpressions: [{key: app.kubernetes.io/component, operator: NotIn, values: [keys]}]
  policyTypes: [Egress]
  egress: [{to: [{ipBlock: {cidr: 10.20.0.7/32}}]}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-api}
spec: {podSelector: {matchLabels: {app.kubernetes.io/component: api}}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-jobs, namespace: nullify-jobs}
spec: {podSelector: {}}
`
	const cluster = `{"items":[
{"metadata":{"name":"nullify-workload-egress","labels":{"app.kubernetes.io/instance":"nullify"}},"spec":{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"nullify"}},"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}},
{"metadata":{"name":"ours"},"spec":{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"nullify"}},"egress":[{"to":[{"ipBlock":{"cidr":"10.30.0.9/32"}}]}]}}]}`
	hooks := strings.Replace(preflightHooks, "labels: {", `labels: {app.kubernetes.io/instance: nullify, nullify.io/workload: "true", `, 1)
	setForTest(t, &policyWait, 0)

	for _, upgrade := range []bool{true, false} {
		calls := fakeToolsWithInput(t, []response{
			{match: "kubectl*get secret*", out: "secret/found"},
			{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
			{match: "kubectl*get networkpolicies*", out: cluster},
			{match: "kubectl*exec*k8s-preflight*", out: `{"check":"objectstore.sast","status":"fail","detail":"context deadline exceeded"}`, exit: 1},
		})
		values := externalDatabase()
		values.hooks, values.manifest = hooks, manifest
		r := &report{out: new(strings.Builder)}

		checkPlannedPreflight(t.Context(), testKube(), values, upgrade, r)

		require.Equal(t, []checkResult{{check: "objectstore.sast", status: statusFail, detail: "context deadline exceeded"}}, r.results)
		got := strings.Join(loggedCalls(t, calls), "\n")
		require.Regexp(t, `delete networkpolicy/nullify-preflight-[0-9a-f]{6}-0 `, got)
		require.Regexp(t, `delete networkpolicy/nullify-preflight-[0-9a-f]{6}-2 `, got)
		require.NotRegexp(t, `networkpolicy/nullify-preflight-[0-9a-f]{6}-3 `, got)
		require.NotRegexp(t, `(delete|patch|replace) networkpolicy/(nullify-workload-egress|ours)`, got)
	}

	fakeTools(t, []response{{match: "kubectl*get networkpolicies*", out: cluster}})
	pod, _, _, err := selfContainedPreflight(hooks, "nullify")
	require.NoError(t, err)
	copies, err := plannedEgress(t.Context(), testKube(), manifest, pod)
	require.NoError(t, err)

	metadata := pod["metadata"].(map[string]any)
	run := metadata["name"].(string)
	only := map[string]any{"matchLabels": map[string]any{preflightRunLabel: run}}
	require.Equal(t, map[string]any{"app.kubernetes.io/component": "preflight", "nullify.io/workload": "true", preflightRunLabel: run}, metadata["labels"])
	egress := func(cidr string) []any {
		return []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": cidr}}}}}
	}
	require.Len(t, copies, 3)
	require.Equal(t, map[string]any{"podSelector": only, "policyTypes": []any{"Egress"}, "egress": egress("10.20.0.7/32")}, copies["networkpolicy/"+run+"-0"]["spec"])
	require.Equal(t, map[string]any{"podSelector": only, "egress": egress("10.30.0.9/32")}, copies["networkpolicy/"+run+"-1"]["spec"])
	require.Equal(t, []any{map[string]any{"from": []any{map[string]any{"podSelector": only}}}}, copies["networkpolicy/"+run+"-2"]["spec"].(map[string]any)["ingress"])
}

func TestSelects(t *testing.T) {
	labels := map[string]any{"app": "nullify", "component": "preflight"}
	expression := func(key, operator string, values ...any) map[string]any {
		return map[string]any{"matchExpressions": []any{map[string]any{"key": key, "operator": operator, "values": values}}}
	}
	for _, tt := range []struct {
		name     string
		selector map[string]any
		want     bool
	}{
		{name: "empty", want: true},
		{name: "a label", selector: map[string]any{"matchLabels": map[string]any{"app": "nullify"}}, want: true},
		{name: "another value", selector: map[string]any{"matchLabels": map[string]any{"app": "other"}}},
		{name: "In", selector: expression("component", "In", "api", "preflight"), want: true},
		{name: "In, not listed", selector: expression("component", "In", "api")},
		{name: "NotIn", selector: expression("component", "NotIn", "api"), want: true},
		{name: "NotIn, no such label", selector: expression("zone", "NotIn", "a"), want: true},
		{name: "NotIn, listed", selector: expression("component", "NotIn", "preflight")},
		{name: "Exists", selector: expression("component", "Exists"), want: true},
		{name: "DoesNotExist", selector: expression("component", "DoesNotExist")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, selects(tt.selector, labels))
		})
	}
}
