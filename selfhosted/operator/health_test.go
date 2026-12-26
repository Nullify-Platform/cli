package operator

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func init() { healthRetryInterval = time.Millisecond }

func decodeJSON[T any](t *testing.T, data string) T {
	t.Helper()
	var value T
	require.NoError(t, json.Unmarshal([]byte(data), &value))
	return value
}

func TestRolloutProblems(t *testing.T) {
	tests := []struct {
		name string
		list string
		want []string
	}{
		{name: "rolled out",
			list: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":3},"spec":{"replicas":2},"status":{"observedGeneration":3,"replicas":2,"readyReplicas":2,"updatedReplicas":2}},
				{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql","generation":1},"spec":{"replicas":1},"status":{"observedGeneration":1,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"currentRevision":"a","updateRevision":"a"}},
				{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":2,"numberReady":2,"numberAvailable":2,"updatedNumberScheduled":2}}]}`},
		{name: "a new spec not yet observed",
			list: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":4},"spec":{"replicas":2},"status":{"observedGeneration":3,"replicas":2,"readyReplicas":2,"updatedReplicas":2}}]}`,
			want: []string{"deployment/nullify-api 2/2 ready, 2 updated"}},
		{name: "old Pods still serve",
			list: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":3},"spec":{"replicas":2},"status":{"observedGeneration":3,"replicas":3,"readyReplicas":2,"updatedReplicas":1}}]}`,
			want: []string{"deployment/nullify-api 2/2 ready, 1 updated"}},
		{name: "a StatefulSet on an old revision",
			list: `{"items":[{"kind":"StatefulSet","metadata":{"name":"nullify-minio","generation":2},"spec":{"replicas":1},"status":{"observedGeneration":2,"replicas":1,"readyReplicas":1,"updatedReplicas":1,"currentRevision":"a","updateRevision":"b"}}]}`,
			want: []string{"statefulset/nullify-minio 1/1 ready, 1 updated"}},
		{name: "a database that is stopped",
			list: `{"items":[{"kind":"StatefulSet","metadata":{"name":"nullify-postgresql","generation":2},"spec":{"replicas":0},"status":{"observedGeneration":2,"currentRevision":"a","updateRevision":"a"}}]}`,
			want: []string{"statefulset/nullify-postgresql is scaled to 0, so nothing that needs it can work"}},
		{name: "an Alloy collector is unavailable on a node",
			list: `{"items":[{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":2,"numberReady":1,"numberAvailable":1,"updatedNumberScheduled":2}}]}`,
			want: []string{"daemonset/nullify-alloy 1/2 ready, 1 available, 2 updated"}},
		{name: "an Alloy collector still uses the previous spec",
			list: `{"items":[{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":2},"status":{"observedGeneration":2,"desiredNumberScheduled":2,"numberReady":2,"numberAvailable":2,"updatedNumberScheduled":1}}]}`,
			want: []string{"daemonset/nullify-alloy 2/2 ready, 2 available, 1 updated"}},
		{name: "an observed Alloy spec can have no eligible nodes",
			list: `{"items":[{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":1},"status":{"observedGeneration":1,"desiredNumberScheduled":0}}]}`},
		{name: "a newer Alloy spec with zero nodes is not yet observed",
			list: `{"items":[{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":2},"status":{"observedGeneration":1}}]}`,
			want: []string{"daemonset/nullify-alloy 0/0 ready, 0 available, 0 updated"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, rolloutProblems(decodeJSON[rolloutList](t, tt.list)))
		})
	}
}

func TestCheckRolloutWarnsWhenAlloyHasNoEligibleNodes(t *testing.T) {
	fakeTools(t, []response{{
		match: "kubectl * get deployment,statefulset,daemonset *",
		out:   `{"items":[{"kind":"DaemonSet","metadata":{"name":"nullify-alloy","generation":1},"status":{"observedGeneration":1}}]}`,
	}})
	k := &kube{namespace: "nullify", release: "nullify"}
	r := &report{table: true}

	checkRollout(t.Context(), k, r)

	require.Equal(t, []checkResult{
		{check: "rollout", status: statusPass, detail: "1 Deployments, StatefulSets and DaemonSets rolled out"},
		{check: "alloy", status: statusWarn, detail: "no eligible nodes for log and telemetry collection"},
	}, r.results)
}

func TestCheckPullCredentials(t *testing.T) {
	now := time.Date(2026, 12, 9, 6, 0, 0, 0, time.UTC)
	const success = "kubernetes.io/dockerconfigjson|2026-12-09T06:45:00Z"
	const fix = pullSecretFix
	const inRelease = "image pull credentials (nullify)"
	const inJobs = "image pull credentials (nullify-jobs)"
	tests := []struct {
		name, values string
		responses    []response
		want         []checkResult
	}{
		{name: "unmanaged credentials are unchecked", values: `{}`},
		{
			name:   "the release and distinct default job namespace are checked",
			values: `{"advanced":{"images":{"pullCredentials":{"enabled":true}}}}`,
			responses: []response{
				{match: "kubectl --namespace nullify get secret nullify-registry *", out: success},
				{match: "kubectl --namespace nullify-jobs get secret nullify-registry *", out: "kubernetes.io/dockerconfigjson|2026-12-09T06:00:00Z"},
			},
			want: []checkResult{
				{check: inRelease, status: statusPass, detail: "Secret nullify/nullify-registry expires at 2026-12-09T06:45:00Z"},
				{check: inJobs, status: statusFail, detail: "Secret nullify-jobs/nullify-registry expired at 2026-12-09T06:00:00Z", fix: fix, remedy: remedyPullSecret},
			},
		},
		{
			name:      "a shared job namespace and custom Secret are checked once",
			values:    `{"advanced":{"images":{"pullCredentials":{"enabled":true,"secretName":"pull"}},"jobs":{"namespace":"nullify"}}}`,
			responses: []response{{match: "kubectl --namespace nullify get secret pull *", out: success}},
			want:      []checkResult{{check: inRelease, status: statusPass, detail: "Secret nullify/pull expires at 2026-12-09T06:45:00Z"}},
		},
		{
			name:      "a login that nothing refreshed in time warns before it expires",
			values:    `{"advanced":{"images":{"pullCredentials":{"enabled":true}},"jobs":{"namespace":"nullify"}}}`,
			responses: []response{{match: "kubectl --namespace nullify get secret nullify-registry *", out: "kubernetes.io/dockerconfigjson|2026-12-09T06:09:00Z"}},
			want: []checkResult{{check: inRelease, status: statusWarn, fix: fix, remedy: remedyPullSecret,
				detail: "Secret nullify/nullify-registry expires at 2026-12-09T06:09:00Z and its refresh is overdue: after that, no new Pod can pull an image"}},
		},
		{
			name:   "missing Secret and wrong type",
			values: `{"advanced":{"images":{"pullCredentials":{"enabled":true}}}}`,
			responses: []response{
				{match: "kubectl --namespace nullify get secret nullify-registry *"},
				{match: "kubectl --namespace nullify-jobs get secret nullify-registry *", out: "Opaque|2026-12-09T06:45:00Z"},
			},
			want: []checkResult{
				{check: inRelease, status: statusFail, detail: "Secret nullify/nullify-registry is missing", fix: fix, remedy: remedyPullSecret},
				{check: inJobs, status: statusFail, detail: "Secret nullify-jobs/nullify-registry must be a kubernetes.io/dockerconfigjson Secret", fix: fix, remedy: remedyPullSecret},
			},
		},
		{
			name:   "invalid annotation and read errors do not reveal output",
			values: `{"advanced":{"images":{"pullCredentials":{"enabled":true}}}}`,
			responses: []response{
				{match: "kubectl --namespace nullify get secret nullify-registry *", out: "kubernetes.io/dockerconfigjson|invalid-annotation"},
				{match: "kubectl --namespace nullify-jobs get secret nullify-registry *", exit: 1, stderr: "private fixture error value"},
			},
			want: []checkResult{
				{check: inRelease, status: statusFail, detail: "Secret nullify/nullify-registry needs a valid nullify.io/registry-credential-expires-at annotation", fix: fix, remedy: remedyPullSecret},
				{check: inJobs, status: statusFail, detail: "could not read Secret nullify-jobs/nullify-registry metadata", remedy: remedyPullSecret},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, tt.responses)
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			k := &kube{namespace: "nullify", release: "nullify"}
			r := &report{table: true}

			checkPullCredentials(t.Context(), k, values, now, r)

			require.Equal(t, tt.want, r.results)
			calls := loggedCalls(t, log)
			require.Len(t, calls, len(tt.responses))
			for _, call := range calls {
				require.Contains(t, call, `--output=jsonpath={.type}{"|"}{.metadata.annotations.nullify\.io/registry-credential-expires-at}`)
			}
		})
	}
}

func TestCrashLoopResult(t *testing.T) {
	tests := []struct {
		name string
		pods string
		want checkResult
	}{
		{name: "running",
			pods: `{"items":[{"metadata":{"name":"nullify-api-1"},"status":{"containerStatuses":[{"name":"api","state":{"running":{}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusPass, detail: "no container in CrashLoopBackOff"}},
		{name: "a crash loop",
			pods: `{"items":[{"metadata":{"name":"nullify-api-1","labels":{"app.kubernetes.io/component":"api"}},"status":{"containerStatuses":[{"name":"api","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}},
				{"metadata":{"name":"nullify-dex-1"},"status":{"containerStatuses":[{"name":"dex","state":{"waiting":{"reason":"ContainerCreating"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusFail, detail: "nullify-api-1/api in CrashLoopBackOff", fix: "nullify selfhosted logs api -- --previous -c api shows the last crash"}},
		{name: "an init container crash loop with a termination message",
			pods: `{"items":[{"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"pipelineworker"}},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error","message":"FATAL: the CA file is absent: postgres://app:hunter2hunter2@db/nullify\n"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusFail,
				detail: "nullify-worker-1 init container wait-for-schema in CrashLoopBackOff (exit code 1: FATAL: the CA file is absent: postgres://%5BREDACTED%5D@db/nullify)",
				fix:    "nullify selfhosted logs pipelineworker -- --previous -c wait-for-schema shows the last crash"}},
		{name: "an init container crash loop without a termination message",
			pods: `{"items":[{"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"pipelineworker"}},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":137,"reason":"OOMKilled"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusFail, detail: "nullify-worker-1 init container wait-for-schema in CrashLoopBackOff (exit code 137: OOMKilled)",
				fix: "nullify selfhosted logs pipelineworker -- --previous -c wait-for-schema shows the last crash"}},
		{name: "an init container that runs again after a failure",
			pods: `{"items":[{"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"pipelineworker"}},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","state":{"running":{}},"lastState":{"terminated":{"exitCode":1,"message":"the sign-in was refused"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusFail, detail: "nullify-worker-1 init container wait-for-schema failed (exit code 1: the sign-in was refused)",
				fix: "nullify selfhosted logs pipelineworker -- --previous -c wait-for-schema shows the last crash"}},
		{name: "an init container that failed and waits for its next run",
			pods: `{"items":[{"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"pipelineworker"}},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","state":{"terminated":{"exitCode":1,"message":"the sign-in was refused"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusFail, detail: "nullify-worker-1 init container wait-for-schema failed (exit code 1: the sign-in was refused)",
				fix: "nullify selfhosted logs pipelineworker -- -c wait-for-schema shows the last crash"}},
		{name: "an init container that succeeded after a failure",
			pods: `{"items":[{"metadata":{"name":"nullify-worker-1","labels":{"app.kubernetes.io/component":"pipelineworker"}},"status":{"phase":"Running","initContainerStatuses":[{"name":"wait-for-schema","state":{"terminated":{"exitCode":0}},"lastState":{"terminated":{"exitCode":1,"message":"the sign-in was refused"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusPass, detail: "no container in CrashLoopBackOff"}},
		{name: "an init container that runs beside the others and failed once",
			pods: `{"items":[{"metadata":{"name":"nullify-api-1","labels":{"app.kubernetes.io/component":"api"}},"status":{"phase":"Running","conditions":[{"type":"Initialized","status":"True"}],"initContainerStatuses":[{"name":"mesh-proxy","ready":true,"restartCount":1,"state":{"running":{}},"lastState":{"terminated":{"exitCode":1}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusPass, detail: "no container in CrashLoopBackOff"}},
		{name: "an init container of a background Job only warns",
			pods: `{"items":[{"metadata":{"name":"nullify-retention-1","labels":{"app.kubernetes.io/component":"retention"},"ownerReferences":[{"kind":"Job"}]},"status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-schema","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusWarn, detail: "nullify-retention-1 init container wait-for-schema in CrashLoopBackOff (exit code 1: Error)",
				fix: "nullify selfhosted logs retention -- --previous -c wait-for-schema shows the last crash"}},
		{name: "an init container of a Job Pod that ended",
			pods: `{"items":[{"metadata":{"name":"nullify-retention-1","labels":{"app.kubernetes.io/component":"retention"},"ownerReferences":[{"kind":"Job"}]},"status":{"phase":"Failed","initContainerStatuses":[{"name":"wait-for-schema","state":{"terminated":{"exitCode":1}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusPass, detail: "no container in CrashLoopBackOff"}},
		{name: "a crash loop of a background Job only warns",
			pods: `{"items":[{"metadata":{"name":"nullify-retention-1","labels":{"app.kubernetes.io/component":"retention"},"ownerReferences":[{"kind":"Job"}]},"status":{"containerStatuses":[{"name":"r","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}`,
			want: checkResult{check: "crash loops", status: statusWarn, detail: "nullify-retention-1/r in CrashLoopBackOff", fix: "nullify selfhosted logs retention -- --previous -c r shows the last crash"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, crashLoopResult(decodeJSON[podList](t, tt.pods)))
		})
	}
}

func TestPreflightResults(t *testing.T) {
	missing := checkResult{check: "k8s-preflight", status: statusFail,
		fix: "check the toolbox Pod events and verify the schema-runner image includes k8s-preflight"}
	tests := []struct {
		name   string
		out    string
		runErr error
		want   []checkResult
	}{
		{name: "every status",
			out: `{"check":"postgres.version","status":"pass","detail":"17.4"}
{"check":"postgres.extensions","status":"fail","detail":"vector is not installed in nullify","fix":"CREATE EXTENSION vector"}
{"check":"postgres.connections","status":"warn","detail":"380 of 400 in use"}
{"check":"objectstore.acme-sast","status":"skip","detail":"not checked"}
`,
			runErr: ErrCommand,
			want: []checkResult{
				{check: "postgres.version", status: statusPass, detail: "17.4"},
				{check: "postgres.extensions", status: statusFail, detail: "vector is not installed in nullify", fix: "CREATE EXTENSION vector"},
				{check: "postgres.connections", status: statusWarn, detail: "380 of 400 in use"},
				{check: "objectstore.acme-sast", status: statusNotChecked, detail: "not checked"},
			}},
		{name: "an unknown status fails",
			out:  `{"check":"migrations","status":"maybe","detail":"x"}`,
			want: []checkResult{{check: "migrations", status: statusFail, detail: `unknown status "maybe": x`}}},
		{name: "a failed command after a passing check",
			out:    `{"check":"postgres.connect","status":"pass","detail":"connected"}`,
			runErr: errors.New("unexpected EOF"),
			want: []checkResult{
				{check: "postgres.connect", status: statusPass, detail: "connected"},
				{check: "k8s-preflight", status: statusFail, detail: "probe did not complete: unexpected EOF",
					fix: "check the toolbox Pod events, then rerun nullify selfhosted health"},
			}},
		{name: "an unreadable stream after a passing check",
			out: `{"check":"postgres.connect","status":"pass","detail":"connected"}` + "\n" + strings.Repeat("x", 65<<10),
			want: []checkResult{
				{check: "postgres.connect", status: statusPass, detail: "connected"},
				{check: "k8s-preflight", status: statusFail, detail: "read check output: bufio.Scanner: token too long",
					fix: "check the toolbox Pod events, then rerun nullify selfhosted health"},
			}},
		{name: "no binary", runErr: errors.New("exec: k8s-preflight: not found"),
			want: []checkResult{{check: missing.check, status: missing.status, detail: "exec: k8s-preflight: not found", fix: missing.fix}}},
		{name: "no answer in time", runErr: fmt.Errorf("%w: %w: no answer", ErrConnectionLost, ErrTimeout),
			want: []checkResult{{check: "k8s-preflight", status: statusFail,
				detail: "the checks in the Pod did not end in 5m0s: an address that they need does not answer, for example the outbound proxy, the database or the object store",
				fix:    "check that the firewall and the network policies let the Pods reach the database, the object store and the proxy: advanced.networkPolicy.allowedEgressCIDRs has their private addresses"}}},
		{name: "no answer in time after a failed check",
			out:    `{"check":"outbound proxy","status":"fail","detail":"no answer"}`,
			runErr: fmt.Errorf("%w: %w: no answer", ErrConnectionLost, ErrTimeout),
			want: []checkResult{
				{check: "outbound proxy", status: statusFail, detail: "no answer"},
				{check: "k8s-preflight", status: statusFail,
					detail: "the checks in the Pod did not end in 5m0s: an address that they need does not answer, for example the outbound proxy, the database or the object store",
					fix:    "check that the firewall and the network policies let the Pods reach the database, the object store and the proxy: advanced.networkPolicy.allowedEgressCIDRs has their private addresses"},
			}},
		{name: "no output", want: []checkResult{{check: missing.check, status: missing.status, detail: "printed no check", fix: missing.fix}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, preflightResults([]byte(tt.out), tt.runErr))
		})
	}
}

func TestLLMPreflightResult(t *testing.T) {
	const skipped = "provider anthropic-compatible: not checked: no free connectivity check is available"
	tests := []struct {
		name   string
		out    string
		runErr error
		want   checkResult
	}{
		{name: "provider check passes",
			out:  "provider anthropic: ok\nmodel sonnet-5.5 (large tier): ok\n",
			want: checkResult{check: "ai providers", status: statusPass, detail: "model sonnet-5.5 (large tier): ok"}},
		{name: "a skip stays visible before model output",
			out:  skipped + "\nmodel sonnet-5.5 (role standard): not checked: no model lookup\n",
			want: checkResult{check: "ai providers", status: statusNotChecked, detail: skipped}},
		{name: "a real failure takes precedence over skips",
			out:    skipped + "\nprovider openai-compatible: failed: credential rejected\n",
			runErr: errors.New("exit status 1"),
			want: checkResult{check: "ai providers", status: statusFail,
				detail: skipped + " provider openai-compatible: failed: credential rejected exit status 1",
				fix:    "check the API key Secrets and the egress to the provider; nullify selfhosted doctor --in-cluster"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, llmPreflightResult([]byte(tt.out), tt.runErr))
		})
	}
}

func TestCheckAIGatewayWithoutBroker(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get configmap nullify-config -o json", out: `{"data":{}}`}})
	k := &kube{namespace: "nullify", release: "nullify"}
	r := &report{table: true}

	checkAIGateway(t.Context(), k, r)

	require.Equal(t, []checkResult{{check: "ai gateway", status: statusSkip,
		detail: "the chart does not configure a broker token vendor"}}, r.results)
}

func TestCertificateResult(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		source string
		days   int
		want   checkResult
	}{
		{name: "valid", source: sourceCustomer, days: 90,
			want: checkResult{check: "cert", status: statusPass, detail: "nullify.acme.example expires 2027-02-28"}},
		{name: "a certificate of the customer ends in ten days", source: sourceCustomer, days: 10,
			want: checkResult{check: "cert", status: statusWarn, detail: "nullify.acme.example expires 2026-12-10 (10 days left)", fix: certificateRenewals[sourceCustomer].fix}},
		{name: "cert-manager renews 15 days before the end", source: sourceCertManager, days: 12,
			want: checkResult{check: "cert", status: statusPass, detail: "nullify.acme.example expires 2026-12-12"}},
		{name: "cert-manager is late", source: sourceCertManager, days: 9,
			want: checkResult{check: "cert", status: statusWarn, detail: "nullify.acme.example expires 2026-12-09 (9 days left)", fix: certificateRenewals[sourceCertManager].fix}},
		{name: "CloudNativePG is late", source: sourceCNPG, days: 6,
			want: checkResult{check: "cert", status: statusWarn, detail: "nullify.acme.example expires 2026-12-06 (6 days left)", fix: certificateRenewals[sourceCNPG].fix}},
		{name: "a certificate of secrets init", source: sourceNullify, days: 29,
			want: checkResult{check: "cert", status: statusWarn, detail: "nullify.acme.example expires 2026-12-29 (29 days left)", fix: certificateRenewals[sourceNullify].fix}},
		{name: "expired", source: sourceCustomer, days: -1,
			want: checkResult{check: "cert", status: statusFail, detail: "nullify.acme.example expires 2026-11-29 (expired)", fix: certificateRenewals[sourceCustomer].fix}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{Subject: pkix.Name{CommonName: "nullify.acme.example"}, NotAfter: now.AddDate(0, 0, tt.days)}
			require.Equal(t, tt.want, certificateResult("cert", cert, tt.source, now))
		})
	}
}

func TestCheckCertificates(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	cert := func(name string, days int) string {
		return string(testCertificate(t, []string{name}, now.AddDate(-1, 0, 0), now.AddDate(0, 0, days)))
	}
	temporal := []tlsSecretFact{{Secret: "temporal-certificates", Keys: []string{"tls.crt", "ca.crt"}, Use: "Temporal", Source: sourceCertManager}}
	tests := []struct {
		name   string
		values string
		facts  []tlsSecretFact
		tls    string
		ca     string
		want   map[string]string
	}{
		{name: "Temporal certificates before their renewal", facts: temporal, tls: cert("temporal", 20), ca: cert("ca", 20),
			want: map[string]string{"certificate temporal-certificates tls.crt": statusPass, "certificate temporal-certificates ca.crt": statusPass}},
		{name: "an expired intermediate", facts: temporal, tls: cert("temporal", 90) + cert("intermediate", -1), ca: cert("ca", 90),
			want: map[string]string{"certificate temporal-certificates tls.crt": statusFail, "certificate temporal-certificates ca.crt": statusPass}},
		{name: "an old CA beside a new one", facts: temporal, tls: cert("temporal", 90), ca: cert("old", -1) + cert("new", 90),
			want: map[string]string{"certificate temporal-certificates tls.crt": statusPass, "certificate temporal-certificates ca.crt": statusWarn}},
		{name: "no valid CA", facts: temporal, tls: cert("temporal", 90), ca: cert("old", -2) + cert("ca", -1),
			want: map[string]string{"certificate temporal-certificates tls.crt": statusPass, "certificate temporal-certificates ca.crt": statusFail}},
		{name: "no certificate in the key", facts: temporal, tls: cert("temporal", 90),
			want: map[string]string{"certificate temporal-certificates tls.crt": statusPass, "certificate temporal-certificates ca.crt": statusFail}},
		{name: "a chart that lists no Secret", want: map[string]string{"certificates": statusNotChecked}},
		{name: "a release without a certificate", facts: []tlsSecretFact{}, want: map[string]string{"certificates": statusSkip}},
		{name: "the trusted CAs", facts: []tlsSecretFact{}, values: `{"advanced":{"trust":{"caConfigMap":"corp-ca"}}}`, ca: cert("corp", 5),
			want: map[string]string{"certificate advanced.trust.caConfigMap": statusWarn}},
		{name: "a load balancer that ends TLS", facts: []tlsSecretFact{}, values: `{"domain":"acme.example","ingress":{"mode":"ingress"},"tls":{"mode":"upstream"}}`,
			want: map[string]string{"served certificate acme.example": statusWarn}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			object := func(encode func(string) string) string {
				raw, err := json.Marshal(map[string]any{"data": map[string]string{"tls.crt": encode(tt.tls), "ca.crt": encode(tt.ca)}})
				require.NoError(t, err)
				return string(raw)
			}
			fakeTools(t, []response{
				{match: "kubectl * get secret temporal-certificates *", out: object(func(text string) string { return base64.StdEncoding.EncodeToString([]byte(text)) })},
				{match: "kubectl * get configmap corp-ca *", out: object(func(text string) string { return text })},
			})
			values, err := decodeValues(mustMap(t, cmp.Or(tt.values, "{}")))
			require.NoError(t, err)
			values.facts.TLSSecrets = tt.facts
			address := ""
			k := &kube{namespace: "nullify", release: "nullify", opts: Options{Network: servedChain{err: errNoCertificate, address: &address}}}
			r := &report{table: true}

			checkCertificates(t.Context(), k, values, now, r)

			statuses := map[string]string{}
			for _, result := range r.results {
				statuses[result.check] = result.status
			}
			require.Equal(t, tt.want, statuses)
		})
	}
}

func TestPendingJobs(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	pods := `{"items":[
		{"metadata":{"name":"sast-1-abc","labels":{"job-name":"sast-1"},"creationTimestamp":"2026-11-30T11:30:00Z"},"status":{"phase":"Pending"}},
		{"metadata":{"name":"sca-2-abc","labels":{"job-name":"sca-2"},"creationTimestamp":"2026-11-30T11:55:00Z"},"status":{"phase":"Pending"}},
		{"metadata":{"name":"sbom-4-abc","labels":{"job-name":"sbom-4"},"creationTimestamp":"2026-11-30T11:30:00Z"},
			"status":{"phase":"Pending","containerStatuses":[{"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}},
		{"metadata":{"name":"guest-5-abc","creationTimestamp":"2026-11-30T11:30:00Z","deletionTimestamp":"2026-11-30T11:58:00Z"},"status":{"phase":"Pending"}},
		{"metadata":{"name":"dast-3-abc","creationTimestamp":"2026-11-30T10:00:00Z"},"status":{"phase":"Running"}}]}`

	stuck, waiting := pendingJobs(decodeJSON[podList](t, pods), now)

	require.Equal(t, []string{"sbom-4 (30m0s): ImagePullBackOff"}, stuck)
	require.Equal(t, []string{"sast-1 (30m0s)"}, waiting)
}

func TestVolumeResult(t *testing.T) {
	const gi = 1 << 30
	fix := "set a larger size for this volume in the values and run nullify selfhosted upgrade: it changes nothing and prints the steps that grow the volume"
	tests := []struct {
		name           string
		used, capacity uint64
		want           checkResult
	}{
		{name: "half", used: 10 * gi, capacity: 20 * gi, want: checkResult{check: "v", status: statusPass, detail: "50% used (10.0Gi of 20.0Gi)"}},
		{name: "over 80%", used: 17 * gi, capacity: 20 * gi, want: checkResult{check: "v", status: statusWarn, detail: "85% used (17.0Gi of 20.0Gi)", fix: fix}},
		{name: "over 90%", used: 19 * gi, capacity: 20 * gi, want: checkResult{check: "v", status: statusFail, detail: "95% used (19.0Gi of 20.0Gi)", fix: fix}},
		{name: "no capacity", want: checkResult{check: "v", status: statusWarn, detail: "capacity unknown"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, volumeResult("v", tt.used, tt.capacity))
		})
	}
}

func TestVulnDatabaseResult(t *testing.T) {
	fix := "nullify selfhosted logs vuln-database; check the refresh CronJobs (vulndb-*) in nullify selfhosted status"
	tests := []struct {
		name string
		body string
		want checkResult
	}{
		{name: "fresh", body: `{"status":"ok","syncers":[{"name":"osv","healthy":true,"data_age":"3h0m0s"},{"name":"grype","healthy":true,"data_age":"5h0m0s"}]}`,
			want: checkResult{check: "vulnerability data", status: statusPass, detail: "fresh: osv 3h0m0s, grype 5h0m0s"}},
		{name: "no source", body: `{"status":"ok"}`,
			want: checkResult{check: "vulnerability data", status: statusWarn, detail: "the matcher reports no source, so the age of the data is unknown", fix: fix}},
		{name: "stale enrichment", body: `{"status":"degraded","syncers":[{"name":"osv","healthy":true}],"enrichment_sources":[{"name":"kev","healthy":false,"error":"stale ingestion or upstream data"}]}`,
			want: checkResult{check: "vulnerability data", status: statusWarn, detail: "stale: kev: stale ingestion or upstream data", fix: staleVulnDataFix}},
		{name: "stale native publication", body: `{"status":"degraded","sources":[{"name":"osv","healthy":false,"error":"native advisory publication is stale"}]}`,
			want: checkResult{check: "vulnerability data", status: statusWarn, detail: "stale: osv: native advisory publication is stale", fix: staleVulnDataFix}},
		{name: "stale matcher data", body: `{"status":"unhealthy","syncers":[{"name":"grype","healthy":false,"error":"stale data"}]}`,
			want: checkResult{check: "vulnerability data", status: statusFail, detail: "unhealthy: grype: stale data", fix: fix}},
		{name: "fresh native publication", body: `{"status":"ok","sources":[{"name":"osv","healthy":true,"data_as_of":"2026-12-17T01:00:00Z"}]}`,
			want: checkResult{check: "vulnerability data", status: statusPass, detail: "fresh: osv of 2026-12-17T01:00:00Z"}},
		{name: "the first import failed", body: `{"status":"import_failed","sources":[{"name":"osv","healthy":false,"error":"the first import failed 3 times; last error: timeout"}]}`,
			want: checkResult{check: "vulnerability data", status: statusFail, detail: "import_failed: osv: the first import failed 3 times; last error: timeout", fix: fix}},
		{name: "first import", body: `{"status":"importing","syncers":[{"name":"osv","healthy":false,"importing":true,"error":"no successful sync recorded yet"},{"name":"grype","healthy":true,"data_age":"1h0m0s"}]}`,
			want: checkResult{check: "vulnerability data", status: statusWarn, detail: "importing: osv: no successful sync recorded yet",
				fix: "the vulndb-refresh Job imports the data; scans wait for it. Progress: nullify selfhosted vulndata status"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var report vulnReadyz
			require.NoError(t, json.Unmarshal([]byte(tt.body), &report))
			require.Equal(t, tt.want, vulnDatabaseResult(report))
		})
	}
}

func TestVulnDatabaseResultBundleModeOmitsOnlineCronJobHints(t *testing.T) {
	var importing vulnReadyz
	require.NoError(t, json.Unmarshal([]byte(`{"status":"importing","sources":[{"name":"osv","healthy":false,"error":"no data yet"}]}`), &importing))
	got := vulnDatabaseResultFor(importing, true)
	require.Contains(t, got.fix, "vulndb-bundle")
	require.NotContains(t, got.fix, "vulndb-refresh")

	var degraded vulnReadyz
	require.NoError(t, json.Unmarshal([]byte(`{"status":"degraded","sources":[{"name":"osv","healthy":false,"error":"stale"}]}`), &degraded))
	gotDegraded := vulnDatabaseResultFor(degraded, true)
	require.Contains(t, gotDegraded.fix, "vulndb-bundle")
	require.NotContains(t, gotDegraded.fix, "vulndb-*")

	feed := vendorFeed{Name: "redhat", Healthy: false, Error: "failed"}.resultFor(true)
	require.Contains(t, feed.fix, "vulndb-bundle")
	require.NotContains(t, feed.fix, "vulndb-redhat")

	notice := releaseNotice{Signature: "missing"}.resultFor(time.Now(), true)
	require.Contains(t, notice.fix, "vulndb-bundle")
	require.NotContains(t, notice.fix, "vulndb-release-index")
}

func unavailableFeed(name string) checkResult {
	return checkResult{check: "vulnerability feed " + name, status: statusWarn,
		detail: "not healthy, the last import is unknown. Cause: the import state is unavailable",
		fix:    "correct the cause, for example the egress to the feed; the CronJob vulndb-" + name + " tries again on its schedule"}
}

// TestVendorFeedResults reads /readyz bodies that the vulnerability database
// served (testdata/readyz-*.json): a vendor feed that fails gets its own
// warning with the cause, and a coverage gap stays visible on a pass.
func TestVendorFeedResults(t *testing.T) {
	redhatCause := "vendor collection is incomplete: rhel: [ERROR] last retry of GET https://security.access.redhat.com/data/csaf/v2/advisories/2026/rhsa-2026_111662.json failed with 404 Client Error: Not Found for url: https://security.access.redhat.com/data/csaf/v2/advisories/2026/rhsa-2026_111662.json"
	tests := []struct {
		name        string
		fixture     string
		wantStatus  string
		wantDetail  string
		wantFailing []checkResult
	}{
		{name: "a failing vendor feed", fixture: "readyz-vendor-feed-failing.json", wantStatus: statusPass,
			wantDetail: "fresh: osv of 2026-12-17T22:18:29Z",
			wantFailing: []checkResult{{check: "vulnerability feed redhat", status: statusWarn,
				detail: "failing since 2026-12-17T08:18:29Z, never imported, so its findings are missing. Cause: 3 imports failed since the last success; last error: " + redhatCause,
				fix:    "correct the cause, for example the egress to the feed; the CronJob vulndb-redhat tries again on its schedule"}}},
		{name: "an unreadable vendor import state", fixture: "readyz-vendor-state-unavailable.json", wantStatus: statusPass,
			wantDetail: "fresh: osv of 2026-12-17T22:18:29Z",
			wantFailing: []checkResult{
				unavailableFeed("amazon"), unavailableFeed("redhat"), unavailableFeed("oracle"), unavailableFeed("fedora"),
				unavailableFeed("photon"), unavailableFeed("arch"), unavailableFeed("eol"),
			}},
		{name: "a coverage gap", fixture: "readyz-vendor-feed-gap.json", wantStatus: statusPass,
			wantDetail: "fresh: osv of 2026-12-17T22:18:29Z; coverage gap: redhat left out 1 advisories that the vendor does not serve (RHSA-2026:111662)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("testdata", tt.fixture))
			require.NoError(t, err)
			var report vulnReadyz
			require.NoError(t, json.Unmarshal(body, &report))

			result := vulnDatabaseResult(report)
			var failing []checkResult
			for _, feed := range report.VendorSources {
				if !feed.Healthy {
					failing = append(failing, feed.result())
				}
			}

			require.Equal(t, tt.wantStatus, result.status)
			require.Equal(t, tt.wantDetail, result.detail)
			require.Equal(t, tt.wantFailing, failing)
		})
	}
}

// TestReleaseNoticeResult reads the release_index of a /readyz body. A known
// notice stays in an old index, and an old index without one is not a pass.
func TestReleaseNoticeResult(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	const (
		upgrade = "nullify selfhosted upgrade shows the path to a newer release"
		refresh = "connected: correct the cause of the failed read, for example the egress to the distribution service, and the daily CronJob vulndb-release-index reads the index again; with offline bundles: import the newest one with nullify selfhosted vulndata import"
		unknown = "not known whether the release is withdrawn or a newer one has a security fix: "
	)
	tests := []struct {
		name string
		body string
		want checkResult
	}{
		{name: "no notice", body: `{"signature":"verified","read_at":"2026-12-25T04:41:00Z"}`,
			want: checkResult{status: statusPass, detail: "not withdrawn, no newer release with a security fix; release index read 2026-12-25T04:41:00Z"}},
		{name: "withdrawn", body: `{"signature":"verified","read_at":"2026-12-25T04:41:00Z","withdrawn":"it loses data"}`,
			want: checkResult{status: statusWarn, detail: "the release is withdrawn: it loses data; release index read 2026-12-25T04:41:00Z", fix: upgrade}},
		{name: "a withdrawal stays in an old index", body: `{"signature":"verified","read_at":"2026-11-01T04:41:00Z","problem":"no route to host","withdrawn":"it loses data","security_fix":true,"security_fix_version":"1.4.2"}`,
			want: checkResult{status: statusWarn, detail: "the release is withdrawn: it loses data; a newer release has a security fix, upgrade to 1.4.2; release index read 2026-11-01T04:41:00Z; the last read failed: no route to host", fix: upgrade}},
		{name: "a security fix", body: `{"signature":"verified","read_at":"2026-12-25T04:41:00Z","security_fix":true,"security_fix_version":"1.4.2"}`,
			want: checkResult{status: statusWarn, detail: "a newer release has a security fix, upgrade to 1.4.2; release index read 2026-12-25T04:41:00Z", fix: upgrade}},
		{name: "a withdrawn security fix without a replacement", body: `{"signature":"verified","read_at":"2026-12-25T04:41:00Z","security_fix":true}`,
			want: checkResult{status: statusWarn, detail: "a newer release had a security fix but is withdrawn, and no release replaces it yet; release index read 2026-12-25T04:41:00Z", fix: "nullify selfhosted update check shows when a new release is available"}},
		{name: "an old index without a notice", body: `{"signature":"verified","read_at":"2026-12-10T04:41:00Z"}`,
			want: checkResult{status: statusWarn, detail: unknown + "the index is older than 14 days; release index read 2026-12-10T04:41:00Z", fix: refresh}},
		{name: "not read yet", body: `{"signature":"missing"}`,
			want: checkResult{status: statusWarn, detail: "not known whether the release is withdrawn or a newer one has a security fix; release index never read", fix: "connected: the first read comes with the next daily run of the CronJob vulndb-release-index; with offline bundles: import one with nullify selfhosted vulndata import"}},
		{name: "not read yet without signature", body: `{}`,
			want: checkResult{status: statusWarn, detail: "not known whether the release is withdrawn or a newer one has a security fix; release index never read", fix: "connected: the first read comes with the next daily run of the CronJob vulndb-release-index; with offline bundles: import one with nullify selfhosted vulndata import"}},
		{name: "never read", body: `{"signature":"missing","problem":"no route to host"}`,
			want: checkResult{status: statusWarn, detail: unknown + "no verified release index; release index never read; the last read failed: no route to host", fix: refresh}},
		{name: "a wrong signature", body: `{"signature":"rejected","read_at":"2026-12-25T04:41:00Z","problem":"it does not verify"}`,
			want: checkResult{status: statusWarn, detail: unknown + "no verified release index; release index read 2026-12-25T04:41:00Z; the last read failed: it does not verify", fix: refresh}},
		{name: "a wrong signature without read time or problem", body: `{"signature":"rejected"}`,
			want: checkResult{status: statusWarn, detail: unknown + "no verified release index; release index never read", fix: refresh}},
		{name: "a withdrawal without read time", body: `{"signature":"verified","withdrawn":"it loses data"}`,
			want: checkResult{status: statusWarn, detail: "the release is withdrawn: it loses data; release index never read", fix: upgrade}},
		{name: "a security fix without read time", body: `{"signature":"verified","security_fix":true,"security_fix_version":"1.4.2"}`,
			want: checkResult{status: statusWarn, detail: "a newer release has a security fix, upgrade to 1.4.2; release index never read", fix: upgrade}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var notice releaseNotice
			require.NoError(t, json.Unmarshal([]byte(tt.body), &notice))
			tt.want.check = "release notices"
			require.Equal(t, tt.want, notice.result(now))
		})
	}
}

func TestReportTable(t *testing.T) {
	tests := []struct {
		name    string
		results []checkResult
		want    string
		wantErr error
	}{
		{name: "warnings and skips pass",
			results: []checkResult{
				{check: "rollout", status: statusPass, detail: "12 rolled out"},
				{check: "gitmirror", status: statusSkip, detail: "not installed"},
				{check: "volume data-nullify-minio-0", status: statusWarn, detail: "85% used", fix: "expand the PVC"},
			},
			want: "PASS         rollout\n             12 rolled out\n" +
				"SKIP         gitmirror\n             not installed\n" +
				"WARN         volume data-nullify-minio-0\n             85% used\n             fix: expand the PVC\n"},
		{name: "a failure fails the command",
			results: []checkResult{{check: "postgres.extensions", status: statusFail, detail: "vector\nmissing", fix: "CREATE EXTENSION vector"}},
			want:    "FAIL         postgres.extensions\n             vector missing\n             fix: CREATE EXTENSION vector\n",
			wantErr: ErrChecksFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			r := &report{out: &out, table: true}
			for _, result := range tt.results {
				r.add(result)
			}
			r.flush()
			require.Equal(t, tt.want, out.String())
			require.ErrorIs(t, r.result(), tt.wantErr)
		})
	}
}

func TestWorkloadFacts(t *testing.T) {
	const (
		api     = `{"kind":"deployment","name":"nullify-api","component":"api","replicas":2}`
		worker  = `{"kind":"deployment","name":"nullify-pipelineworker-new","component":"pipelineworker","replicas":1,"versioned":true}`
		planned = `{"kind":"deployment","name":"nullify-router","component":"router","replicas":0}`
		scaled  = `{"kind":"deployment","name":"nullify-router","component":"router"}`
		purge   = `{"kind":"cronjob","name":"nullify-tenant-retention","component":"tenant-retention"}`
	)
	deployment := func(name, component string, replicas int, annotations string) string {
		return fmt.Sprintf(`{"kind":"Deployment","metadata":{"name":%q,"labels":{"app.kubernetes.io/component":%q},"annotations":{%s}},"spec":{"replicas":%d}}`, name, component, annotations, replicas)
	}
	running := []string{deployment("nullify-api", "api", 2, ""), deployment("nullify-pipelineworker-new", "pipelineworker", 1, ""),
		`{"kind":"CronJob","metadata":{"name":"nullify-tenant-retention"},"spec":{}}`}
	exist := func(n int) checkResult {
		return checkResult{check: expectedWorkloadsCheck, status: statusPass, detail: fmt.Sprintf("%d exist", n)}
	}
	none := checkResult{check: stoppedWorkloadsCheck, status: statusPass, detail: "none"}
	for _, tt := range []struct {
		name  string
		facts []string
		mode  string
		items []string
		want  []checkResult
	}{
		{name: "all run", facts: []string{api, worker, purge}, items: running, want: []checkResult{exist(3), none}},
		{name: "the worker of the build before still runs", facts: []string{worker}, items: []string{deployment("nullify-pipelineworker-old", "pipelineworker", 1, "")}, want: []checkResult{exist(1), none}},
		{name: "a workload is missing", facts: []string{api, worker, purge}, items: running[1:], want: []checkResult{
			{check: expectedWorkloadsCheck, status: statusFail, detail: "missing: deployment/nullify-api", fix: "nullify selfhosted upgrade with the same values renders them again"}, none}},
		{name: "somebody scaled the API to 0", facts: []string{api}, items: []string{deployment("nullify-api", "api", 0, "")}, want: []checkResult{exist(1),
			{check: stoppedWorkloadsCheck, status: statusFail, detail: "scaled to 0, and the values want them to run: deployment/nullify-api", fix: "kubectl --context prod --namespace nullify scale deployment/nullify-api --replicas=2"}}},
		{name: "somebody scaled an autoscaled workload to 0", facts: []string{scaled}, items: []string{deployment("nullify-router", "router", 0, "")}, want: []checkResult{exist(1),
			{check: stoppedWorkloadsCheck, status: statusFail, detail: "scaled to 0, and the values want them to run: deployment/nullify-router", fix: "kubectl --context prod --namespace nullify scale deployment/nullify-router --replicas=1"}}},
		{name: "a maintenance operation stopped the API", facts: []string{api}, items: []string{deployment("nullify-api", "api", 0, `"`+replicasAnnotation+`":"2"`)}, want: []checkResult{exist(1),
			{check: stoppedWorkloadsCheck, status: statusWarn, detail: "a maintenance operation stopped deployment/nullify-api", fix: "nullify selfhosted maintenance status"}}},
		{name: "the values keep a workload at 0", facts: []string{planned}, items: []string{deployment("nullify-router", "router", 0, "")}, want: []checkResult{exist(1),
			{check: stoppedWorkloadsCheck, status: statusWarn, detail: "the values keep at 0: deployment/nullify-router"}}},
		{name: "the mode of the values stops the workloads", facts: []string{planned}, mode: maintenanceStopped, items: []string{deployment("nullify-router", "router", 0, "")}, want: []checkResult{exist(1),
			{check: stoppedWorkloadsCheck, status: statusWarn, detail: "advanced.maintenance.mode: stopped keeps 1 workloads at 0", fix: leaveMode + " starts them"}}},
		{name: "a chart without the list", want: []checkResult{
			{check: expectedWorkloadsCheck, status: statusNotChecked, detail: "the chart does not list its workloads", fix: upgradeForFacts}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get deployment,statefulset,daemonset,cronjob *", out: `{"items":[` + strings.Join(tt.items, ",") + `]}`}})
			values := &chartValues{facts: decodeJSON[chartFacts](t, `{"workloads":[`+strings.Join(tt.facts, ",")+`]}`)}
			values.Advanced.Maintenance.Mode = tt.mode
			r := &report{table: true}

			checkWorkloadFacts(t.Context(), testKube(), values, r)

			require.Equal(t, tt.want, r.results)
		})
	}
}

func TestCheckVolumes(t *testing.T) {
	const (
		pod = `{"metadata":{"name":"nullify-postgresql-0","namespace":"nullify"},"spec":{"nodeName":"n1","volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-0"}}],` +
			`"containers":[{"name":"postgresql","volumeMounts":[{"name":"data","mountPath":"/var/lib/postgresql"}]}]},"status":{"phase":"Running","containerStatuses":[{"name":"postgresql","state":{"running":{}}}]}}`
		pending = `{"metadata":{"name":"nullify-postgresql-0","namespace":"nullify"},"spec":{"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-0"}}]},"status":{"phase":"Pending"}}`
		job     = `{"metadata":{"name":"nullify-copy-x","namespace":"nullify"},"spec":{"nodeName":"n1","volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"copy"}}]},"status":{"phase":"Succeeded"}}`
		usage   = `{"pods":[{"volume":[{"capacityBytes":10737418240,"usedBytes":1073741824,"pvcRef":{"name":"data-0","namespace":"nullify"}}]}]}`
		claims  = `{"items":[{"metadata":{"name":"data-0"},"status":{"capacity":{"storage":"10Gi"}}}]}`
		watch   = "watch them with the tools of your storage; your account reads the use with get on nodes/proxy or create on pods/exec"
	)
	kubelet := func(r response) response {
		r.match = "kubectl*get --raw /api/v1/nodes/n1/proxy/stats/summary*"
		return r
	}
	df := func(r response) response {
		r.match = "kubectl*exec nullify-postgresql-0 -c postgresql -- df -Pk /var/lib/postgresql"
		return r
	}
	disk := func(blocks, used int) string {
		return fmt.Sprintf("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sdb %d %d 1 1%% /var/lib/postgresql\n", blocks, used)
	}
	for _, tt := range []struct {
		name      string
		pod       string
		responses []response
		want      checkResult
	}{
		{name: "the kubelet tells the use", pod: pod, responses: []response{kubelet(response{out: usage})},
			want: checkResult{check: "volume data-0", status: statusPass, detail: "10% used (1.0Gi of 10.0Gi)"}},
		{name: "a driver without stats", pod: pod, responses: []response{kubelet(response{out: `{"pods":[]}`}), df(response{out: disk(10<<20, 9<<20)})},
			want: checkResult{check: "volume data-0", status: statusFail, detail: "90% used (9.0Gi of 10.0Gi)", fix: volumeResult("", 1, 1).fix}},
		{name: "a volume on the disk of the node", pod: pod, responses: []response{kubelet(response{out: `{"pods":[]}`}), df(response{out: disk(100<<20, 50<<20)})},
			want: checkResult{check: "volume data-0", status: statusPass, detail: "50% used (50.0Gi of 100.0Gi); the claim is 10.0Gi, and the volume shares the disk of its node", fix: "free or add disk space on the node of this volume"}},
		{name: "no running Pod", pod: pending,
			want: checkResult{check: "volumes not read", status: statusNotChecked, detail: "the use of data-0 is not known: data-0: " + errNotMounted.Error(), fix: watch}},
		{name: "a Job that ended", pod: job, want: checkResult{check: "volumes", status: statusSkip, detail: "no PVC in the release"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, append(tt.responses, response{match: "kubectl*get persistentvolumeclaims*", out: claims}))
			r := &report{table: true}

			checkVolumes(t.Context(), testKube(), decodeJSON[podList](t, podsJSON(tt.pod)), r)

			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

func TestCheckGitMirror(t *testing.T) {
	shards := func(wanted, ready int) response {
		return response{match: "kubectl*get statefulset nullify-gitmirror-shard*", out: fmt.Sprintf(`{"spec":{"replicas":%d},"status":{"readyReplicas":%d}}`, wanted, ready)}
	}
	router := response{match: "kubectl*get deployment nullify-gitmirror-router*", out: "deployment.apps/nullify-gitmirror-router"}
	for _, tt := range []struct {
		name      string
		responses []response
		want      checkResult
	}{
		{name: "not installed", want: checkResult{status: statusSkip, detail: "not installed"}},
		{name: "each shard is ready", responses: []response{router, shards(2, 2)}, want: checkResult{status: statusPass, detail: "2 of 2 shards ready"}},
		{name: "a shard is not ready", responses: []response{router, shards(2, 1)}, want: checkResult{status: statusFail, detail: "1 of 2 shards ready", fix: "nullify selfhosted logs gitmirror-shard"}},
		{name: "no shard", responses: []response{router, shards(0, 0)}, want: checkResult{status: statusFail, detail: "0 of 0 shards ready", fix: "nullify selfhosted logs gitmirror-shard"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, tt.responses)
			r := &report{table: true}

			checkGitMirror(t.Context(), testKube(), r)

			tt.want.check = "gitmirror"
			require.Equal(t, []checkResult{tt.want}, r.results)
		})
	}
}

func TestReadyResult(t *testing.T) {
	const fix = "nullify selfhosted logs api"
	for _, tt := range []struct {
		name   string
		status int
		body   string
		err    error
		want   checkResult
	}{
		{name: "ready", status: 200, body: `{"status":"ok"}`, want: checkResult{status: statusPass, detail: "ready"}},
		{name: "a dependency is down", status: 503, body: `{"status":"unavailable","failures":["object store"]}`, want: checkResult{status: statusFail, detail: "answered 503, not ready: object store", fix: fix}},
		{name: "an answer without a body", status: 500, want: checkResult{status: statusFail, detail: "answered 500", fix: fix}},
		{name: "a release without the path", status: 404, want: checkResult{status: statusNotChecked, detail: "this release does not tell it", fix: "upgrade the release"}},
		{name: "the server closes the connection", err: ErrCommand, want: checkResult{status: statusFail, detail: ErrCommand.Error(), fix: fix}},
		{name: "no tunnel", err: errNoForward, want: checkResult{status: statusNotChecked, detail: errNoForward.Error(),
			fix: "the rows rollout and pods show whether the Pods run; kubectl port-forward needs create on pods/portforward"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.check = apiReadyCheck
			require.Equal(t, tt.want, readyResult(apiReadyCheck, tt.status, []byte(tt.body), tt.err, fix))
		})
	}
}

// addressNetwork answers each GET with a status or an error.
type addressNetwork struct {
	unresolvedNetwork
	status int
	err    error
}

func (n addressNetwork) Get(context.Context, string) (int, error) { return n.status, n.err }

func TestCheckPublicAddress(t *testing.T) {
	for _, tt := range []struct {
		name    string
		app     string
		network addressNetwork
		want    string
	}{
		{name: "the web app answers", app: "https://nullify.example.com", network: addressNetwork{status: 200}, want: statusPass},
		{name: "a redirect to the sign-in", app: "https://nullify.example.com", network: addressNetwork{status: 302}, want: statusPass},
		{name: "only the load balancer answers", app: "https://nullify.example.com", network: addressNetwork{status: 503}, want: statusFail},
		{name: "no way from this machine", app: "https://nullify.example.com", network: addressNetwork{err: ErrTimeout}, want: statusWarn},
		{name: "a port-forward install", app: "http://127.0.0.1:18080", network: addressNetwork{status: 503}, want: statusSkip},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k := testKube()
			k.opts.Network = tt.network
			r := &report{table: true}

			checkPublicAddress(t.Context(), k, &chartValues{facts: chartFacts{PublicURL: map[string]string{"ui": tt.app}}}, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

// TestGetForwardedSpeaksTheInternalTLS asks a server with and without TLS.
func TestGetForwardedSpeaksTheInternalTLS(t *testing.T) {
	answer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	plain, secure := httptest.NewServer(answer), httptest.NewTLSServer(answer)
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	for _, tt := range []struct {
		name, address string
		wantErr       error
		wantStatus    int
	}{
		{name: "without TLS", address: plain.Listener.Addr().String(), wantStatus: http.StatusOK},
		{name: "with TLS", address: secure.Listener.Addr().String(), wantStatus: http.StatusOK},
		{name: "no tunnel", wantErr: errNoForward},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, port, _ := strings.Cut(tt.address, ":")
			fakeTools(t, []response{{match: "kubectl*port-forward svc/nullify-vuln-database :8080", out: "Forwarding from 127.0.0.1:" + port + " -> 8080\n"}})

			status, _, err := getForwarded(t.Context(), testKube(), "svc/nullify-vuln-database", "8080", "/readyz")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantStatus, status)
		})
	}
}

// TestDoctorAndHealthFindACrashingUpgrade has old Pods that serve and a new Pod
// that crashes.
func TestDoctorAndHealthFindACrashingUpgrade(t *testing.T) {
	for _, args := range [][]string{{"doctor", "--no-pods"}, {"health"}} {
		t.Run(args[0], func(t *testing.T) {
			testHome(t)
			fakeTools(t, append([]response{
				{match: "kubectl*get deployment,statefulset,daemonset *", out: `{"items":[{"kind":"Deployment","metadata":{"name":"nullify-api","generation":2},"spec":{"replicas":1},"status":{"observedGeneration":2,"replicas":2,"readyReplicas":1,"updatedReplicas":1}}]}`},
				{match: "kubectl*get pods --selector app.kubernetes.io/instance=nullify -o json", out: podsJSON(`{"metadata":{"name":"nullify-api-new"},"status":{"containerStatuses":[{"name":"api","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}`)},
			}, healthyRelease(t, `{"platform":"onprem","advanced":{"install":{"testInstall":true}}}`)...))

			out, _, err := runSelfhosted(t, Options{Network: unresolvedNetwork{}}, append([]string{"--kube-context", "prod"}, args...)...)

			require.ErrorIs(t, err, ErrChecksFailed)
			require.Regexp(t, `FAIL +crash loops`, out)
			require.Regexp(t, `FAIL +rollout`, out)
		})
	}
}

func TestCronJobProblems(t *testing.T) {
	tests := []struct {
		name string
		jobs string
		want []string
	}{
		{name: "suspended",
			jobs: `{"items":[{"metadata":{"name":"renew"},"spec":{"suspend":true}}]}`,
			want: []string{"renew is suspended"}},
		{name: "first import that is complete",
			jobs: `{"items":[{"metadata":{"name":"nullify-vulndb-first-import"},"spec":{"suspend":true}},{"metadata":{"name":"nullify-vulndb-first-import-0a1b2c3d4e"},"spec":{"suspend":true}}]}`},
		{name: "data backfill that is complete",
			jobs: `{"items":[{"metadata":{"name":"nullify-backfill-1","labels":{"app.kubernetes.io/component":"backfill"}},"spec":{"suspend":true}}]}`},
		{name: "first import that a maintenance run suspended",
			jobs: `{"items":[{"metadata":{"name":"nullify-vulndb-first-import","annotations":{"` + suspendAnnotation + `":"false"}},"spec":{"suspend":true}}]}`,
			want: []string{"nullify-vulndb-first-import is suspended"}},
		{name: "overdue active run",
			jobs: `{"items":[{"metadata":{"name":"renew"},"spec":{"jobTemplate":{"spec":{"activeDeadlineSeconds":300}}},"status":{"lastScheduleTime":"2026-12-07T11:40:00Z","active":[{}]}}]}`,
			want: []string{"renew has an active run past its 5m0s deadline"}},
		{name: "active run inside grace",
			jobs: `{"items":[{"metadata":{"name":"renew"},"spec":{"jobTemplate":{"spec":{"activeDeadlineSeconds":300}}},"status":{"lastScheduleTime":"2026-12-07T11:55:00Z","active":[{}]}}]}`},
		{name: "active run without a preset deadline",
			jobs: `{"items":[{"metadata":{"name":"backup"},"status":{"lastScheduleTime":"2026-12-07T11:20:00Z","active":[{}]}}]}`},
		{name: "new CronJob", jobs: `{"items":[{"metadata":{"name":"backup"}}]}`},
		{name: "key rotation CronJob that the chart suspends",
			jobs: `{"items":[{"metadata":{"name":"nullify-keys","labels":{"app.kubernetes.io/component":"keys"}},"spec":{"suspend":true,"schedule":"0 0 1 1 *","timeZone":"Etc/UTC"}}]}`},
		{name: "never scheduled after first run was due",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T11:02:00Z"},"spec":{"timeZone":"Etc/UTC","schedule":"15 * * * *"}}]}`,
			want: []string{"backup missed its run at 2026-12-07T11:15:00Z"}},
		{name: "missed run in a non-UTC time zone",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T10:55:00Z"},"spec":{"timeZone":"America/New_York","schedule":"0 6 * * *"}}]}`,
			want: []string{"backup missed its run at 2026-12-07T11:00:00Z"}},
		{name: "time zone unavailable",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T11:02:00Z"},"spec":{"timeZone":"No/Such_Zone","schedule":"15 * * * *"}}]}`,
			want: []string{`backup cannot check its next run: read time zone "No/Such_Zone": unknown time zone No/Such_Zone`}},
		{name: "time zone unspecified",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T11:02:00Z"},"spec":{"schedule":"15 * * * *"}}]}`,
			want: []string{"backup cannot check its next run: the CronJob has no explicit time zone"}},
		{name: "invalid schedule",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T11:02:00Z"},"spec":{"timeZone":"UTC","schedule":"invalid"}}]}`,
			want: []string{`backup cannot check its next run: read schedule "invalid": Expected exactly 5 fields, found 1: invalid`}},
		{name: "waiting for the first daily run",
			jobs: `{"items":[{"metadata":{"name":"backup","creationTimestamp":"2026-12-07T11:02:00Z"},"spec":{"timeZone":"UTC","schedule":"0 17 * * *"}}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
			require.Equal(t, tt.want, cronJobProblems(decodeJSON[cronJobList](t, tt.jobs), now))
		})
	}
}

func TestFirstImportProgress(t *testing.T) {
	pods := decodeJSON[podList](t, `{"items":[
		{"metadata":{"name":"old","labels":{"batch.kubernetes.io/job-name":"nullify-vulndb-refresh-0a1b2c3d4e"},"creationTimestamp":"2026-12-16T00:00:00Z"},"status":{"phase":"Failed"}},
		{"metadata":{"name":"nvd-cron","labels":{"batch.kubernetes.io/job-name":"nullify-vulndb-nvd-29000000"},"creationTimestamp":"2026-12-16T02:00:00Z"},"status":{"phase":"Running"}},
		{"metadata":{"name":"new","labels":{"batch.kubernetes.io/job-name":"nullify-vulndb-refresh-5f6a7b8c9d"},"creationTimestamp":"2026-12-16T01:00:00Z"},"status":{"phase":"Running",
			"initContainerStatuses":[
				{"name":"wait-for-schema","image":"nullify/schema-runner:1","state":{"terminated":{"exitCode":0}}},
				{"name":"osv","image":"nullify/vuln-database-dbrefresh:1","state":{"terminated":{"exitCode":0}}},
				{"name":"osv-advisories","image":"nullify/vuln-database-dbrefresh:1","state":{"terminated":{"exitCode":0}}}],
			"containerStatuses":[
				{"name":"nvd","image":"nullify/vuln-database-dbrefresh:1","state":{"running":{"startedAt":"2026-12-16T01:05:00Z"}}},
				{"name":"kev","image":"nullify/vuln-database-dbrefresh:1","state":{"terminated":{"exitCode":0}}},
				{"name":"epss","image":"nullify/vuln-database-dbrefresh:1","state":{"waiting":{"reason":"PodInitializing"}}}]}}]}`)

	require.Equal(t, "running nvd (since 2026-12-16T01:05:00Z); waiting epss; done osv, osv-advisories, kev", firstImportProgress(pods, "nullify"))
	require.Empty(t, firstImportProgress(pods, "other"))
	require.Empty(t, firstImportProgress(podList{}, "nullify"))
}

func TestFirstImportProgressWithCustomerImages(t *testing.T) {
	pods := decodeJSON[podList](t, `{"items":[
		{"metadata":{"name":"new","labels":{"batch.kubernetes.io/job-name":"nullify-vulndb-refresh-5f6a7b8c9d"},"creationTimestamp":"2026-12-16T01:00:00Z"},"status":{"phase":"Running",
			"initContainerStatuses":[
				{"name":"ca-bundle","image":"registry.example.com/hardened/base:1","state":{"terminated":{"exitCode":0}}},
				{"name":"wait-for-schema","image":"registry.example.com/hardened/schema:1","state":{"terminated":{"exitCode":0}}},
				{"name":"osv","image":"registry.example.com/hardened/vulndb-refresh:1","state":{"terminated":{"exitCode":0}}}],
			"containerStatuses":[
				{"name":"nvd","image":"registry.example.com/hardened/vulndb-refresh:1","state":{"running":{"startedAt":"2026-12-16T01:05:00Z"}}}]}}]}`)

	require.Equal(t, "running nvd (since 2026-12-16T01:05:00Z); done osv", firstImportProgress(pods, "nullify"))
}

func TestIsFirstImportJobMatchesTheJobNameOfTheChart(t *testing.T) {
	long := strings.Repeat("r", 45)
	for _, tt := range []struct {
		name, job, release string
		want               bool
	}{
		{name: "first import Job", job: "nullify-vulndb-refresh-0a1b2c3d4e", release: "nullify", want: true},
		{name: "first import Job of a long release name", job: long + "-vulndb-0a1b2c3d4e", release: long, want: true},
		{name: "Job of the first import CronJob", job: "nullify-vulndb-first-import-29956100", release: "nullify", want: true},
		{name: "Job of a first import CronJob with a key", job: "nullify-vulndb-first-import-0a1b2c3d-29956100", release: "nullify", want: true},
		{name: "Job of a first import CronJob with a key and a long release name", job: "a-long-release-name-of-vulndb-first-import-0a1b2c3d-29956100", release: "a-long-release-name-of-the-team", want: true},
		{name: "first import CronJob of another release", job: "other-vulndb-first-import-29956100", release: "nullify"},
		{name: "Job of a refresh CronJob", job: "nullify-vulndb-nvd-29000000", release: "nullify"},
		{name: "Job of another release", job: "other-vulndb-refresh-0a1b2c3d4e", release: "nullify"},
		{name: "digest that is not hex", job: "nullify-vulndb-refresh-0a1b2c3d4z", release: "nullify"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isFirstImportJob(tt.job, tt.release))
		})
	}
}

func TestCheckTemporalNamespaceWithoutTheJob(t *testing.T) {
	for _, tt := range []struct {
		name   string
		values string
		want   string
	}{
		{name: "external Temporal: the hook Job is removed one day after it completed",
			values: `{"advanced":{"temporal":{"mode":"external","namespace":"nullify","external":{"createNamespace":true}}}}`, want: statusPass},
		{name: "bundled Temporal: the Job is kept", values: `{"advanced":{"temporal":{"mode":"bundled","namespace":"nullify"}}}`, want: statusWarn},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*", out: `{"items":[]}`}})
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			r := &report{table: true}

			checkTemporalNamespace(t.Context(), k, values, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
		})
	}
}

func TestDoctorReportsExpiredPullSecret(t *testing.T) {
	fakeTools(t, []response{
		{match: "helm --namespace nullify get metadata nullify --output json", out: `{"revision":3,"version":"1.4.0","appVersion":"1.4.0","status":"deployed"}`},
		{match: "kubectl --namespace nullify get secret nullify-registry *", out: "kubernetes.io/dockerconfigjson|2020-01-01T00:00:00Z"},
		{match: "kubectl --namespace nullify-jobs get secret nullify-registry *", out: "kubernetes.io/dockerconfigjson|2020-01-01T00:00:00Z"},
		{match: "kubectl*", out: `{"items":[]}`},
	})
	values, err := decodeValues(mustMap(t, `{"advanced":{"images":{"pullCredentials":{"enabled":true}}}}`))
	require.NoError(t, err)
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	releaseChecks(t.Context(), k, values, releaseCheckOptions{}, r)

	require.Contains(t, r.results, checkResult{check: "image pull credentials (nullify)", status: statusFail,
		detail: "Secret nullify/nullify-registry expired at 2020-01-01T00:00:00Z", fix: pullSecretFix, remedy: remedyPullSecret})
}

func TestIsBundleImportJob(t *testing.T) {
	for _, tt := range []struct {
		name, job, release string
		want               bool
	}{
		{name: "with the key of the bundle", job: "nullify-vulndb-bundle-0a1b2c3d-29956100", release: "nullify", want: true},
		{name: "with a long release name", job: "a-long-release-name-of-vulndb-bundle-0a1b2c3d-29956100", release: "a-long-release-name-of-the-team", want: true},
		{name: "the CronJob", job: "nullify-vulndb-bundle-0a1b2c3d", release: "nullify"},
		{name: "another release", job: "other-vulndb-bundle-0a1b2c3d-29956100", release: "nullify"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isBundleImportJob(tt.job, tt.release))
		})
	}
}

func TestOnlyAReleaseThatCannotServeRollsBack(t *testing.T) {
	fail := func(check string) *report {
		return &report{failed: 1, results: []checkResult{{check: check, status: statusFail}}}
	}
	for _, check := range []string{"rollout", "expected workloads", "crash loops", "pod startup", "migrations"} {
		u := &upgradeRun{}
		require.ErrorIs(t, u.recordHealth(fail(check)), ErrChecksFailed, check)
	}
	for _, check := range []string{"certificate nullify-tls tls.crt", "ingress certificate", "volume data-nullify-postgresql-0", "image pull credentials (nullify)", "ai providers", "vulnerability data", "pending jobs", "postgres.connections", "stopped workloads", "api", "api dependencies", "public address"} {
		u := &upgradeRun{}
		require.NoError(t, u.recordHealth(fail(check)), check)
		require.Equal(t, []string{check}, u.open)
	}
	u := &upgradeRun{}
	require.NoError(t, u.recordHealth(&report{results: []checkResult{{check: "pod startup", status: statusWarn}}}))
	require.Empty(t, u.open)
}

func TestNeedsAction(t *testing.T) {
	require.True(t, needsAction(fmt.Errorf("upgrade: %w", &outcomeError{code: ExitNeedsAction, err: ErrChecksFailed})))
	require.False(t, needsAction(ErrChecksFailed))
	require.False(t, needsAction(&outcomeError{code: ExitUpdateAvailable, err: ErrChecksFailed}))
	require.False(t, needsAction(nil))
}

// TestHealthProposesNoRestoreForACronJob checks that the fix of a suspended
// CronJob is never a command that replaces data.
func TestHealthProposesNoRestoreForACronJob(t *testing.T) {
	fakeTools(t, []response{{match: "kubectl * get cronjob *", out: `{"items":[{"metadata":{"name":"renew"},"spec":{"suspend":true}}]}`}})
	r := &report{table: true}

	checkCronJobs(t.Context(), &kube{namespace: "nullify", release: "nullify"}, time.Now(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.NotContains(t, r.results[0].fix, "restore")
	require.NotContains(t, r.results[0].fix, "rollback")
}
