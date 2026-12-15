package operator

import (
	"context"
	"crypto/tls"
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
	c := &setupCheck{s: &settings{}, net: unresolvedNetwork{}, lic: &installLicenseFile{claims: LicenseClaims{Region: "au"}}}
	r := &report{table: true}

	c.checkEgress(t.Context(), r)

	require.NotEmpty(t, r.results)
	for _, result := range r.results {
		require.Equal(t, statusFail, result.status)
		require.Contains(t, result.detail, "does not resolve")
		require.Contains(t, result.fix, "ask Nullify for a licence that names the service URLs")
	}
}
