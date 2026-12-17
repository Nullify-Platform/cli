package operator

import (
	"bytes"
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
