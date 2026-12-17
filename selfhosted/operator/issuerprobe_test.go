package operator

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func issuerValues() *chartValues {
	values := &chartValues{manifest: plannedAPI}
	values.Identity.Mode, values.Identity.IssuerURL = "oidc", "https://sso.corp.example/realms/acme"
	return values
}

func TestIssuerReachResultNamesTheNodeThatCannotReachIt(t *testing.T) {
	values := issuerValues()
	values.Advanced.NetworkPolicy.Enabled = true

	got := issuerReachResult(issuerReach{reached: []string{"b"}, failed: []string{"a"}, cause: "timed out"}, "sso.corp.example:443", values, true)

	require.Equal(t, statusFail, got.status)
	require.Contains(t, got.detail, "an api Pod on a cannot reach sso.corp.example:443")
	require.Contains(t, got.detail, "an api Pod on b can: some sign-ins fail")
	require.Contains(t, got.fix, "advanced.networkPolicy.allowedEgressCIDRs")
	require.Contains(t, got.fix, "controller Pods")
}

func TestIssuerReachResultWithoutAProbeIsAWarning(t *testing.T) {
	got := issuerReachResult(issuerReach{untested: []string{"a"}}, "sso.corp.example:443", issuerValues(), true)

	require.Equal(t, statusWarn, got.status)
}

func TestPlannedIssuerProbeRunsOnEachNodeThatAcceptsTheAPI(t *testing.T) {
	const ready = `"status":{"conditions":[{"type":"Ready","status":"True"}]}`
	calls := fakeTools(t, []response{
		{match: "kubectl *get nodes *", out: `{"items":[{"metadata":{"name":"a","labels":{"pool":"nullify"}},` + ready + `},{"metadata":{"name":"b","labels":{"pool":"nullify"}},` + ready + `},{"metadata":{"name":"c"},` + ready + `}]}`},
		{match: "kubectl *get pod *", out: `{"status":{"containerStatuses":[{"ready":true}]}}`},
		{match: "kubectl *apply *"},
		{match: "kubectl *exec *"},
		{match: "kubectl *delete pod *"},
		{match: "kubectl *get networkpolicies *", out: `{"items":[]}`},
	})
	r := &report{out: new(bytes.Buffer)}
	k := &kube{release: "nullify", namespace: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

	(&setupCheck{k: k, values: issuerValues()}).probePlannedIssuer(t.Context(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusPass, r.results[0].status, r.results[0].detail)
	require.Contains(t, r.results[0].detail, "2 nodes")
	log, err := os.ReadFile(calls)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(string(log), " delete pod "), "each probe Pod is removed")
}

// noDialWait removes the time between two attempts of dial.
func noDialWait(t *testing.T) {
	t.Helper()
	wait := dialRetryWait
	dialRetryWait = 0
	t.Cleanup(func() { dialRetryWait = wait })
}

func TestDialTellsABlockedAddressFromALostExec(t *testing.T) {
	tests := []struct {
		name   string
		exit   int
		stderr string
		lost   bool
		calls  int
	}{
		{name: "reached", calls: 1},
		{name: "blocked", exit: 1, stderr: "command terminated with exit code 1", calls: 2},
		{name: "the Kubernetes API does not answer", exit: 1, stderr: "Unable to connect to the server: net/http: TLS handshake timeout", lost: true, calls: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			noDialWait(t)
			calls := fakeTools(t, []response{{match: "kubectl *exec *", exit: tt.exit, stderr: tt.stderr}})
			box := &toolbox{k: &kube{release: "nullify", namespace: "nullify"}, pod: "probe"}

			_, err := box.dial(t.Context(), "sso.corp.example", "443")

			require.Equal(t, tt.exit != 0, err != nil)
			require.Equal(t, tt.lost, errors.Is(err, ErrConnectionLost))
			require.Len(t, loggedCalls(t, calls), tt.calls)
		})
	}
}

func TestIssuerReachResultOfALostExecDoesNotBlameTheNetwork(t *testing.T) {
	lost := fmt.Errorf("%w: no answer", ErrConnectionLost)

	got := issuerReachResult(issuerReach{untested: []string{"a"}, lost: lost}, "sso.corp.example:443", issuerValues(), true)

	require.Equal(t, statusWarn, got.status)
	require.Contains(t, got.detail, "is not tested")
	require.NotContains(t, got.fix, "allowedEgressCIDRs")
}

func TestIssuerReachResultNamesTheProxyAndTheDNS(t *testing.T) {
	values := issuerValues()
	values.Advanced.NetworkPolicy.Enabled = true
	tests := []struct {
		name  string
		proxy string
		cause string
		fix   string
	}{
		{name: "the proxy is blocked", proxy: "http://proxy:3128", cause: "timed out", fix: "add it to advanced.proxy.noProxy"},
		{name: "the proxy does not resolve", proxy: "http://proxy:3128", cause: "nc: bad address 'proxy'", fix: "correct advanced.proxy.httpsProxy"},
		{name: "the issuer does not resolve", cause: "nc: bad address 'sso.corp.example'", fix: "make the DNS of the cluster resolve sso.corp.example"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := issuerReachResult(issuerReach{failed: []string{"a"}, cause: tt.cause, proxy: tt.proxy}, "proxy:3128", values, true)

			require.Equal(t, statusFail, got.status)
			require.Contains(t, got.fix, tt.fix)
			require.NotContains(t, got.fix, "controller Pods")
		})
	}
}

func TestRefuseOwnerAsMasterReadsThePlannedOwner(t *testing.T) {
	values := &chartValues{}
	require.ErrorIs(t, refuseOwnerAsMaster("postgres", values), ErrInvalidOption)

	values.PostgreSQL.External.OwnerUser = "nullify_owner"

	require.NoError(t, refuseOwnerAsMaster("postgres", values))
	require.ErrorIs(t, refuseOwnerAsMaster("nullify_owner", values), ErrInvalidOption)
}

func TestIssuerProbeSaysWhyAPodDoesNotStart(t *testing.T) {
	const ready = `"status":{"conditions":[{"type":"Ready","status":"True"}]}`
	fakeTools(t, []response{
		{match: "kubectl *get nodes *", out: `{"items":[{"metadata":{"name":"a","labels":{"pool":"nullify"}},` + ready + `}]}`},
		{match: "kubectl *apply *", exit: 1, stderr: "pods is forbidden: exceeded quota: no-pods"},
		{match: "kubectl *delete pod *"},
	})
	r := &report{out: new(bytes.Buffer)}
	k := &kube{release: "nullify", namespace: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

	(&setupCheck{k: k, values: issuerValues()}).probePlannedIssuer(t.Context(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusWarn, r.results[0].status)
	require.Contains(t, r.results[0].detail, "exceeded quota: no-pods")
}

func TestIssuerReachResultWarnsWhenAProbePodDidNotStart(t *testing.T) {
	got := issuerReachResult(issuerReach{reached: []string{"a"}, untested: []string{"b"}, notStarted: "exceeded quota"}, "sso.corp.example:443", issuerValues(), false)

	require.Equal(t, statusWarn, got.status)
	require.Contains(t, got.detail, "from 1 node; not tested on b: exceeded quota")
}

func TestProbeBeforeTheInstallNamesThePoliciesOfTheNamespace(t *testing.T) {
	wait := policyWait
	policyWait = 0
	t.Cleanup(func() { policyWait = wait })
	fakeTools(t, []response{{match: "kubectl *get networkpolicies *", out: `{"items":[{"metadata":{"name":"default-deny"}}]}`}})
	k := &kube{release: "nullify", namespace: "nullify"}

	policies := waitPolicies(t.Context(), k, issuerValues(), false)
	failed := withNamespacePolicies(checkResult{status: statusFail, fix: "open the firewall"}, k.namespace, policies)
	passed := withNamespacePolicies(checkResult{status: statusPass}, k.namespace, policies)

	require.Contains(t, failed.fix, "the NetworkPolicy default-deny")
	require.Contains(t, failed.fix, "Else open the firewall")
	require.Empty(t, passed.fix)
}
