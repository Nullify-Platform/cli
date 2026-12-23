package operator

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// TestCheckPlannedPreflightFailsWhenTheTimeEndsAfterAMissingCertificate has a
// Pod that prints only the row that the upgrade repairs, and then hangs.
func TestCheckPlannedPreflightFailsWhenTheTimeEndsAfterAMissingCertificate(t *testing.T) {
	setForTest(t, &execLimit, 2*time.Second)
	calls := fakeToolsWithInput(t, []response{
		{match: "kubectl*get secret nullify-postgresql-tls*"},
		{match: "kubectl*get secret*", out: "secret/found"},
		{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
	})
	hangs := strings.Replace(fakeToolWithInput, "i=0\n", `if [[ "$call" == *" exec "*k8s-preflight* ]]; then echo '{"check":"datastore.postgresTLS","status":"fail"}'; exec sleep 60; fi
i=0
`, 1)
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(calls), "kubectl"), []byte(hangs), 0o700))
	values := externalDatabase()
	values.PostgreSQL.Mode, values.PostgreSQL.Internal.TLS.Enabled = "internal", true
	values.Advanced.Migrations.Mode = "auto"
	r := &report{out: new(strings.Builder)}

	checkPlannedPreflight(t.Context(), testKube(), values, true, r)

	require.ErrorIs(t, r.result(), ErrChecksFailed)
}

const (
	plannedPolicies = `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-internal}
spec:
  podSelector:
    matchLabels: {app.kubernetes.io/instance: nullify}
    matchExpressions: [{key: app.kubernetes.io/component, operator: NotIn, values: [keys]}]
  policyTypes: [Ingress, Egress]
  ingress: [{from: [{podSelector: {matchLabels: {app.kubernetes.io/instance: nullify}}}]}]
  egress: [{to: [{ipBlock: {cidr: 10.20.0.7/32}}], ports: [{protocol: TCP, port: 3128}]}]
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
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: nullify-fqdn}
spec: {endpointSelector: {matchLabels: {nullify.io/workload: "true"}}, egress: [{toFQDNs: [{matchName: proxy.example.com}]}]}
`
	installedPolicies = `{"items":[
{"metadata":{"name":"nullify-internal","annotations":{"meta.helm.sh/release-name":"nullify"}},"spec":{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"nullify"}},"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}},
{"metadata":{"name":"nullify-hook-egress","labels":{"app.kubernetes.io/instance":"nullify"},"annotations":{"helm.sh/hook":"pre-upgrade"}},"spec":{"podSelector":{"matchLabels":{"app.kubernetes.io/component":"preflight"}},"egress":[{"to":[{"ipBlock":{"cidr":"10.9.9.9/32"}}]}]}},
{"metadata":{"name":"ours","labels":{"app.kubernetes.io/instance":"nullify"}},"spec":{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"nullify"}},"egress":[{"to":[{"ipBlock":{"cidr":"10.30.0.9/32"}}]}]}}]}`
	hookPolicy = `
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nullify-hook-egress}
spec: {podSelector: {matchLabels: {app.kubernetes.io/component: preflight}}, egress: [{to: [{ipBlock: {cidr: 10.20.0.7/32}}]}]}
`
)

var releasePodHooks = strings.Replace(preflightHooks, "labels: {", `labels: {app.kubernetes.io/instance: nullify, nullify.io/workload: "true", `, 1)

// TestCheckPlannedPreflightAndTheNetworkPolicies runs the checks with new values
// that change the egress. The label command moves the Pod to the installed
// policies, so the answer of the checks before it is that of the new values.
func TestCheckPlannedPreflightAndTheNetworkPolicies(t *testing.T) {
	const (
		pass    = `{"check":"objectstore.sast","status":"pass","detail":"reachable"}`
		blocked = `{"check":"connectors","status":"fail","detail":"no answer from the proxy"}`
	)
	passed := checkResult{check: "objectstore.sast", status: statusPass, detail: "reachable"}
	for _, tt := range []struct {
		name            string
		installed       string
		upgrade         bool
		hooks           string
		planned, second response
		refuse          string
		want            []checkResult
		wantLabel       int
	}{
		{name: "both pass", upgrade: true, hooks: releasePodHooks, planned: response{out: pass}, second: response{out: pass}, want: []checkResult{passed}, wantLabel: 1},
		{name: "the preflight Job of the chart would fail", upgrade: true, hooks: releasePodHooks, planned: response{out: pass}, second: response{out: blocked, exit: 1}, wantLabel: 1,
			want: []checkResult{passed, {check: plannedCheck, status: statusFail,
				detail: "the new values pass, but this chart starts its own preflight under the network policies of the installed release, which block it: connectors: no answer from the proxy",
				fix:    "first open the addresses: nullify selfhosted config set 'advanced.networkPolicy.allowedEgressCIDRs=[10.20.0.7/32]' --apply. Then run this command again"}}},
		{name: "the installed release has the address already", installed: "10.20.0.7/32", upgrade: true, hooks: releasePodHooks, planned: response{out: pass}, second: response{out: blocked, exit: 1}, wantLabel: 1,
			want: []checkResult{passed, {check: plannedCheck, status: statusFail, detail: "connectors: no answer from the proxy",
				fix: "first add the address that does not answer to advanced.networkPolicy.allowedEgressCIDRs, in a command of its own. Then run this command again"}}},
		{name: "a lost connection in the second run", upgrade: true, hooks: releasePodHooks, planned: response{out: pass}, second: response{exit: 1}, wantLabel: 1,
			want: []checkResult{passed, {check: plannedCheck, status: statusFail, detail: "did not run"}}},
		{name: "the chart has a policy for its hooks", upgrade: true, hooks: releasePodHooks + hookPolicy, planned: response{out: pass}, want: []checkResult{passed}},
		{name: "an install", hooks: releasePodHooks, planned: response{out: pass}, want: []checkResult{passed}},
		{name: "the new values block an address", upgrade: true, hooks: releasePodHooks, planned: response{out: blocked, exit: 1},
			want: []checkResult{{check: "connectors", status: statusFail, detail: "no answer from the proxy"}, {check: plannedCheck, status: statusWarn,
				detail: "the Pod of the checks has no label app.kubernetes.io/instance: if a rule outside this namespace, a Cilium or Calico policy of yours or a security group admits the Pods of the release by that label, it does not admit this Pod"}}},
		{name: "a refused policy", upgrade: true, hooks: releasePodHooks, refuse: "admission webhook denied the request",
			want: []checkResult{{check: plannedCheck, status: statusFail}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setForTest(t, &policyWait, 0)
			tt.planned.match = "kubectl*exec*k8s-preflight*"
			responses := []response{
				{match: "kubectl*get secret*", out: "secret/found"},
				{match: "kubectl*get serviceaccounts*", out: `{"items":[]}`},
				{match: "kubectl*get networkpolicy --selector*", out: `{"items":[
{"metadata":{"name":"ended","creationTimestamp":"2026-01-01T00:00:00Z"}},{"metadata":{"name":"running","creationTimestamp":"2999-01-01T00:00:00Z"}}]}`},
				{match: "kubectl*get networkpolicies*", out: strings.Replace(installedPolicies, "0.0.0.0/0", cmp.Or(tt.installed, "0.0.0.0/0"), 1)},
			}
			calls := fakeToolsWithInput(t, append(responses, tt.planned))
			second := filepath.Join(filepath.Dir(calls), "second")
			tool := filepath.Join(filepath.Dir(calls), "kubectl")
			script := fmt.Sprintf("\nif [[ \"$*\" == *\" label pod \"* ]]; then touch %[1]q; fi\nif [[ -e %[1]q && \"$*\" == *k8s-preflight* ]]; then printf %%s '%[2]s'; exit %[3]d; fi\nif [[ -n %[4]q && \"$*\" == *\" apply \"* ]]; then echo %[4]q >&2; exit 1; fi\n",
				second, tt.second.out, tt.second.exit, tt.refuse)
			require.NoError(t, os.WriteFile(tool, []byte(strings.Replace(string(mustRead(t, tool)), "\n", script, 1)), 0o700))
			values := externalDatabase()
			values.hooks, values.manifest = tt.hooks, plannedPolicies
			values.Advanced.NetworkPolicy.AllowedEgressCIDRs = []string{"10.20.0.7/32"}
			r := &report{out: new(strings.Builder)}

			checkPlannedPreflight(t.Context(), testKube(), values, tt.upgrade, r)

			require.Len(t, r.results, len(tt.want))
			for i, want := range tt.want {
				got := r.results[i]
				require.Equal(t, want.status, got.status, got.detail)
				require.Contains(t, got.detail, want.detail)
				require.Equal(t, want.fix, got.fix)
			}
			require.Len(t, callsWith(t, calls, " label pod "), tt.wantLabel)
			require.Len(t, callsWith(t, calls, "delete networkpolicy ended"), 1)
			require.Empty(t, callsWith(t, calls, "delete networkpolicy running"))
			require.NotEmpty(t, callsWith(t, calls, "networkpolicy/nullify-preflight-egress-"))
		})
	}
}

func TestPlannedEgress(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl*get networkpolicies*", out: installedPolicies}})
	pod, _, _, err := selfContainedPreflight(releasePodHooks, "nullify")
	require.NoError(t, err)

	policies, err := plannedEgress(t.Context(), testKube(), &chartValues{manifest: plannedPolicies, hooks: releasePodHooks}, pod, true)

	require.NoError(t, err)
	require.True(t, policies.hookDiffers)
	only := map[string]any{"matchLabels": map[string]any{preflightRunLabel: policies.run}}
	require.Equal(t, map[string]any{"app.kubernetes.io/component": "preflight", "nullify.io/workload": "true", preflightRunLabel: policies.run},
		pod["metadata"].(map[string]any)["labels"])
	specs := map[string]map[string]any{}
	for ref, policy := range policies.copies {
		specs[strings.Replace(ref, policies.run, "run", 1)] = policy["spec"].(map[string]any)
	}
	require.ElementsMatch(t, []string{"ciliumnetworkpolicy/nullify-preflight-egress-run-0", "networkpolicy/nullify-preflight-egress-run-1",
		"networkpolicy/nullify-preflight-egress-run-2", "networkpolicy/nullify-preflight-egress-run-3"}, sortedKeys(specs))
	require.Equal(t, only, specs["ciliumnetworkpolicy/nullify-preflight-egress-run-0"]["endpointSelector"])
	require.Equal(t, only, specs["networkpolicy/nullify-preflight-egress-run-1"]["podSelector"])
	require.Contains(t, fmt.Sprint(specs["networkpolicy/nullify-preflight-egress-run-1"]["egress"]), "10.20.0.7/32")
	require.Equal(t, only, specs["networkpolicy/nullify-preflight-egress-run-2"]["podSelector"])
	require.Contains(t, fmt.Sprint(specs["networkpolicy/nullify-preflight-egress-run-2"]["egress"]), "10.30.0.9/32")
	require.Equal(t, map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{instanceLabel: "nullify"},
			"matchExpressions": []any{map[string]any{"key": "app.kubernetes.io/component", "operator": "NotIn", "values": []any{"keys"}}}},
		"policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"from": []any{map[string]any{"podSelector": only}}}},
	}, specs["networkpolicy/nullify-preflight-egress-run-3"])
}

// TestPlannedEgressOfTheHooks takes the policy of the preflight from the hooks
// of the new values, and not the one that the last upgrade left.
func TestPlannedEgressOfTheHooks(t *testing.T) {
	for _, manifest := range []string{plannedPolicies, ""} {
		fakeTools(t, []response{{match: "kubectl*get networkpolicies*", out: installedPolicies}})
		pod, _, _, err := selfContainedPreflight(releasePodHooks, "nullify")
		require.NoError(t, err)
		planned := strings.Replace(hookPolicy, "10.20.0.7/32", "10.40.0.1/32", 1)

		policies, err := plannedEgress(t.Context(), testKube(), &chartValues{manifest: manifest, hooks: releasePodHooks + planned}, pod, true)

		require.NoError(t, err)
		require.False(t, policies.hookDiffers)
		copies := fmt.Sprint(policies.copies)
		require.Contains(t, copies, "10.40.0.1/32")
		require.Contains(t, copies, "10.30.0.9/32")
		require.NotContains(t, copies, "10.9.9.9/32")
	}
}

// TestStartPodKeepsTheAnnotationsUnderTheLock starts a Pod that carries the CA
// bundle in its annotations, in a run that holds the maintenance Lease.
func TestStartPodKeepsTheAnnotationsUnderTheLock(t *testing.T) {
	fakeTools(t, nil)
	metadata := map[string]any{"name": "box", "annotations": map[string]any{"nullify.io/hook-file-0": "planned-ca"}}

	_, err := startPod(context.WithValue(t.Context(), runKey{}, "me@laptop/run-1"), testKube(), map[string]any{"metadata": metadata})

	require.NoError(t, err)
	require.Equal(t, map[string]any{"nullify.io/hook-file-0": "planned-ca", runAnnotation: "me@laptop/run-1"}, metadata["annotations"])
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
