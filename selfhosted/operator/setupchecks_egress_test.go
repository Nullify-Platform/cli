package operator

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// unresolvedNetwork is a NetworkProber on which no name resolves.
type unresolvedNetwork struct{}

func (unresolvedNetwork) LookupHost(_ context.Context, host string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (unresolvedNetwork) TLS(context.Context, string, *tls.Config) error { return nil }

func (unresolvedNetwork) PostgresTLS(context.Context, string, *tls.Config) error { return nil }

func (unresolvedNetwork) Get(_ context.Context, raw string) (int, error) {
	return 0, &url.Error{Op: "Get", URL: raw, Err: &net.DNSError{Err: "no such host", Name: hostOf(raw), IsNotFound: true}}
}

func TestCheckEgressNamesAnEndpointThatDoesNotResolve(t *testing.T) {
	c := &setupCheck{s: &settings{}, net: unresolvedNetwork{}, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: LicenseClaims{Region: "au"}}}}
	r := &report{table: true}

	c.checkEgress(t.Context(), r)

	require.NotEmpty(t, r.results)
	for _, result := range r.results {
		require.Equal(t, statusFail, result.status)
		require.Contains(t, result.detail, "does not resolve")
		require.Contains(t, result.fix, "ask Nullify for a licence that names the service URLs")
	}
}

// TestTheAddressOfTheValuesIsTheOneThatSetupTests checks that each check of setup
// uses the distribution address that the release calls.
func TestTheAddressOfTheValuesIsTheOneThatSetupTests(t *testing.T) {
	values := &chartValues{}
	values.Advanced.Images.PullCredentials.Enabled = true
	values.Advanced.Images.PullCredentials.TokenServiceURL = "https://distribution.example.test"
	c := &setupCheck{k: &kube{}, s: &settings{}, a: &answers{}, values: values, net: unresolvedNetwork{}, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: LicenseClaims{Region: "eu"}}}}
	r := &report{table: true}

	c.checkEgress(t.Context(), r)

	require.Contains(t, r.results, checkResult{check: "egress distribution.example.test", status: statusFail,
		detail: tokenServiceValue + " of the release gives https://distribution.example.test, and the name distribution.example.test does not resolve",
		fix:    "correct the address in " + tokenServiceValue + " of the release, or check the DNS of this machine and of the cluster"})
	require.Contains(t, c.clusterEgressTargets(), clusterEgressTarget{name: "distribution", url: "https://distribution.example.test", source: tokenServiceValue})
	require.Contains(t, c.outboundAddresses(""), SetupOutbound{Host: "distribution.example.test", Port: "443", From: fromBoth, Use: outboundUse["distribution"]})
	require.NotContains(t, fmt.Sprint(r.results, c.clusterEgressTargets(), c.outboundAddresses("")), "distribution.eu.nullify.ai")
}

func TestEgressFailureNamesTheProxyOfThisMachineAndOfTheCluster(t *testing.T) {
	err := errors.New("dial tcp 203.0.113.10:443: i/o timeout")

	result := egressFailure("https://distribution.example.test", err, &chartValues{}, false)

	require.Equal(t, statusFail, result.status)
	require.Contains(t, result.fix, "HTTPS_PROXY=<proxy URL>")
	require.Contains(t, result.fix, "advanced.proxy.httpsProxy")
	require.NotContains(t, result.fix, "set the proxy of the install")
}

func TestEgressFailureWarnsWhenTheReleaseHasItsOwnProxy(t *testing.T) {
	values := &chartValues{}
	values.Advanced.Proxy.HTTPSProxy = "http://proxy.example.test:3128"

	result := egressFailure("https://billing.example.test", errors.New("i/o timeout"), values, true)

	require.Equal(t, statusWarn, result.status)
	require.Contains(t, result.detail, "http://proxy.example.test:3128")
}

// refusedNetwork is a NetworkProber that resolves every name and reaches no
// address.
type refusedNetwork struct{ unresolvedNetwork }

func (refusedNetwork) Get(_ context.Context, raw string) (int, error) {
	return 0, &url.Error{Op: "Get", URL: raw, Err: &net.OpError{Op: "dial", Net: "tcp", Err: &net.AddrError{Err: "connection refused", Addr: hostOf(raw)}}}
}

func TestCheckEgressWarnsForAnEndpointThatOnlyTheClusterCalls(t *testing.T) {
	c := &setupCheck{s: &settings{}, net: refusedNetwork{}, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: LicenseClaims{Region: "au"}}}}
	r := &report{table: true}

	c.checkEgress(t.Context(), r)

	statuses := map[string]string{}
	for _, result := range r.results {
		statuses[result.check] = result.status
		require.Contains(t, result.fix, "advanced.proxy.httpsProxy", result.check)
		require.NotContains(t, result.fix, "set the proxy of the install", "setup has no proxy flag: name the values key")
	}
	require.Equal(t, statusWarn, statuses["egress billing.au.nullify.ai"], "only the cluster calls billing, so this machine's egress is not a reason to stop")
	require.Equal(t, statusFail, statuses["egress distribution.au.nullify.ai"], "this machine calls the distribution service itself")
}
