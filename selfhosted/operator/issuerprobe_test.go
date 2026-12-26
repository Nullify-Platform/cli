package operator

import (
	"bytes"
	"errors"
	"fmt"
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

	got := issuerReachResult(issuerReach{reached: []string{"b"}, failed: []string{"a"}, cause: "timed out", fix: "open the firewall"}, "sso.corp.example:443", values, true)

	require.Equal(t, statusFail, got.status)
	require.Contains(t, got.detail, "an api Pod on a cannot reach sso.corp.example:443")
	require.Contains(t, got.detail, "an api Pod on b can: some sign-ins fail")
	require.Contains(t, got.fix, "advanced.networkPolicy.allowedEgressCIDRs")
	require.Contains(t, got.fix, "controller Pods")
	require.Contains(t, got.fix, "Else open the firewall")

	values.Advanced.Proxy.HTTPSProxy = "http://proxy:3128"
	proxied := issuerReachResult(issuerReach{failed: []string{"a"}, fix: "allow this host in the outbound proxy"}, "sso.corp.example:443", values, true)

	require.Equal(t, "allow this host in the outbound proxy", proxied.fix)
}

func TestIssuerReachResultWithoutAProbeIsAWarning(t *testing.T) {
	got := issuerReachResult(issuerReach{untested: []string{"a"}}, "sso.corp.example:443", issuerValues(), true)

	require.Equal(t, statusWarn, got.status)
}

func TestPlannedIssuerProbeRunsOnEachNodeThatAcceptsTheAPI(t *testing.T) {
	const ready = `"status":{"conditions":[{"type":"Ready","status":"True"}]}`
	const issuer = `{"check":"endpoint.sso.corp.example:443","status":"%s","detail":"the outbound proxy refuses it","fix":"allow this host in the outbound proxy"}` + "\n" + `{"check":"clock.skew","status":"%s","detail":"the clock differs"}`
	for _, tt := range []struct {
		name  string
		out   string
		want  map[string]string
		value string
	}{
		{name: "the issuer answers", out: fmt.Sprintf(issuer, "pass", "pass"), want: map[string]string{checkIssuerReach: statusPass}, value: "2 nodes"},
		{name: "the proxy refuses the issuer", out: fmt.Sprintf(issuer, "fail", "pass"), want: map[string]string{checkIssuerReach: statusFail}, value: "the outbound proxy refuses it"},
		{name: "the clock of the nodes is wrong", out: fmt.Sprintf(issuer, "pass", "fail"), want: map[string]string{checkIssuerReach: statusPass, clockCheck: statusFail}, value: "2 nodes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			noDialWait(t)
			calls := fakeTools(t, []response{
				{match: "kubectl *get nodes *", out: `{"items":[{"metadata":{"name":"a","labels":{"pool":"nullify"}},` + ready + `},{"metadata":{"name":"b","labels":{"pool":"nullify"}},` + ready + `},{"metadata":{"name":"c"},` + ready + `}]}`},
				{match: "kubectl *get pod *", out: `{"status":{"containerStatuses":[{"ready":true}]}}`},
				{match: "kubectl *apply *"},
				{match: "kubectl *exec *k8s-preflight *-endpoints sso.corp.example:443=https://sso.corp.example:443", out: tt.out},
				{match: "kubectl *delete pod *"},
				{match: "kubectl *get networkpolicies *", out: `{"items":[]}`},
			})
			r := &report{out: new(bytes.Buffer)}
			k := &kube{release: "nullify", namespace: "nullify", stdout: new(bytes.Buffer), stderr: new(bytes.Buffer)}

			(&setupCheck{k: k, values: issuerValues()}).probePlannedIssuer(t.Context(), r)

			statuses := map[string]string{}
			for _, result := range r.results {
				statuses[result.check] = result.status
			}
			require.Equal(t, tt.want, statuses)
			require.Contains(t, r.results[len(r.results)-1].detail, tt.value)
			require.Len(t, callsWith(t, calls, " delete pod "), 2, "each probe Pod is removed")
		})
	}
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
