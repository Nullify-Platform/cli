package operator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// servedChain is a host that completes the handshake with chain.
type servedChain struct {
	NetworkProber
	chain   []*x509.Certificate
	err     error
	address *string
}

func (s servedChain) TLS(_ context.Context, address string, config *tls.Config) error {
	*s.address = address
	if s.err != nil {
		return s.err
	}
	return config.VerifyConnection(tls.ConnectionState{PeerCertificates: s.chain})
}

func TestCheckServedCertificates(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	refused := errors.New("connection refused")
	certificate := func(name string, days int) []*x509.Certificate {
		return []*x509.Certificate{{DNSNames: []string{name}, NotBefore: now.AddDate(0, 0, -100), NotAfter: now.AddDate(0, 0, days)}}
	}
	for _, tt := range []struct {
		name        string
		url         string
		chain       []*x509.Certificate
		err         error
		wantStatus  string
		wantDetail  string
		wantAddress string
	}{
		{name: "private CA", url: "https://acme.example", chain: certificate("acme.example", 200), wantStatus: statusWarn, wantDetail: "this machine does not trust it", wantAddress: "acme.example:443"},
		{name: "ends soon", url: "https://acme.example", chain: certificate("acme.example", 10), wantStatus: statusWarn, wantDetail: "10 days left", wantAddress: "acme.example:443"},
		{name: "ended", url: "https://acme.example", chain: certificate("acme.example", -1), wantStatus: statusFail, wantDetail: "(expired)", wantAddress: "acme.example:443"},
		{name: "names another host", url: "https://acme.example", chain: certificate("other.example", 200), wantStatus: statusFail, wantDetail: "other.example", wantAddress: "acme.example:443"},
		{name: "own port", url: "https://acme.example:8443", err: refused, wantStatus: statusWarn, wantDetail: "connection refused", wantAddress: "acme.example:8443"},
		{name: "not yet valid", url: "https://acme.example", chain: []*x509.Certificate{{DNSNames: []string{"acme.example"}, NotBefore: now.AddDate(0, 0, 1), NotAfter: now.AddDate(0, 0, 200)}},
			wantStatus: statusFail, wantDetail: "valid only from 2026-12-26T00:00:00Z", wantAddress: "acme.example:443"},
		{name: "no certificate", url: "https://acme.example", wantStatus: statusWarn, wantDetail: "sent no certificate", wantAddress: "acme.example:443"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{Domain: "acme.example"}
			values.facts.PublicURL = map[string]string{"ui": tt.url}
			r := &report{table: true}
			address := ""

			checkServedCertificates(t.Context(), servedChain{chain: tt.chain, err: tt.err, address: &address}, values, now, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.wantDetail)
			require.Equal(t, tt.wantAddress, address)
		})
	}
}

func TestCheckServedCertificatesTrustedAndDomainFallback(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	raw := testCertificate(t, []string{"acme.example"}, now.AddDate(0, 0, -10), now.AddDate(0, 0, 200))
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	values := &chartValues{Domain: "acme.example"}
	r := &report{table: true}
	address := ""
	checkServedCertificatesWithRoots(t.Context(), servedChain{chain: []*x509.Certificate{cert}, address: &address}, values, now, testRoots(raw), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusPass, r.results[0].status)
	require.Equal(t, "acme.example:443", address)
}

func TestCheckServedCertificatesDomainFallbackEdgeCases(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	raw := testCertificate(t, []string{"acme.example"}, now.AddDate(0, 0, -10), now.AddDate(0, 0, 200))
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	roots := testRoots(raw)

	for _, tt := range []struct {
		name        string
		domain      string
		publicURL   map[string]string
		wantCount   int
		wantAddress string
	}{
		{name: "domain with port", domain: "acme.example:8443", wantCount: 1, wantAddress: "acme.example:8443"},
		{name: "domain with https scheme and trailing slash", domain: "https://acme.example/", wantCount: 1, wantAddress: "acme.example:443"},
		{name: "domain with http scheme is skipped", domain: "http://acme.example", wantCount: 0},
		{name: "http-only public URL does not fall back to domain", domain: "acme.example", publicURL: map[string]string{"ui": "http://acme.example"}, wantCount: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			values := &chartValues{Domain: tt.domain}
			values.facts.PublicURL = tt.publicURL
			r := &report{table: true}
			address := ""
			checkServedCertificatesWithRoots(t.Context(), servedChain{chain: []*x509.Certificate{cert}, address: &address}, values, now, roots, r)

			require.Len(t, r.results, tt.wantCount)
			require.Equal(t, tt.wantAddress, address)
			if tt.wantCount == 1 {
				require.Equal(t, statusPass, r.results[0].status)
			}
		})
	}
}
