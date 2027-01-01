package operator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func domainsCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "domains",
		Short: "Check the DNS record and the served certificate of each host name of the release",
		Long: "domains checks each host name that people, browsers and webhooks open: whether its DNS record points at the\n" +
			"load balancer of the release, and whether the certificate that the host serves names it, is trusted and does\n" +
			"not end soon. It reads the certificate from the host, so it also sees one of a load balancer or a gateway.\n" +
			"Run it on a machine that reaches the hosts. It changes nothing.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			values, err := installedRelease(cmd.Context(), k)
			if err != nil {
				return err
			}

			r := &report{out: cmd.OutOrStdout(), table: true}
			defer r.flush()
			c := &setupCheck{k: k, s: s, values: values, net: s.network(), now: s.now(), installed: true}
			c.checkNames(cmd.Context(), r)
			checkServedCertificates(cmd.Context(), c.net, values, c.now, r)
			return r.result()
		},
	}
}

// errNoCertificate is the error of a host that ends the handshake without a certificate.
var errNoCertificate = errors.New("the host sent no certificate")

// checkServedCertificates reads the certificate that each HTTPS host of the
// release serves, whatever ends TLS there.
func checkServedCertificates(ctx context.Context, prober NetworkProber, values *chartValues, now time.Time, r *report) {
	var roots *x509.CertPool
	transport, _ := http.DefaultTransport.(*http.Transport)
	hasDefaultRoots := transport != nil && transport.TLSClientConfig != nil && transport.TLSClientConfig.RootCAs != nil
	hasCABundle := values != nil && values.Advanced.Trust.CABundle != ""
	if hasDefaultRoots || hasCABundle {
		roots = defaultRootCAs(transport)
		if hasCABundle {
			roots.AppendCertsFromPEM([]byte(values.Advanced.Trust.CABundle))
		}
	}
	checkServedCertificatesWithRoots(ctx, prober, values, now, roots, r)
}

func checkServedCertificatesWithRoots(ctx context.Context, prober NetworkProber, values *chartValues, now time.Time, roots *x509.CertPool, r *report) {
	if values == nil {
		return
	}
	checked := map[string]bool{}
	es := endpoints(values, nil)
	for _, e := range es {
		u, err := url.Parse(e.URL)
		if err != nil || u.Scheme != "https" || checked[u.Host] {
			continue
		}
		checked[u.Host] = true
		address := net.JoinHostPort(u.Hostname(), firstNonEmpty(u.Port(), "443"))
		r.add(servedCertificate(ctx, prober, u.Hostname(), address, values.ingressCertificateSource(), now, roots))
	}
	if len(es) == 0 {
		if host, address, ok := domainEndpoint(values.Domain); ok {
			r.add(servedCertificate(ctx, prober, host, address, values.ingressCertificateSource(), now, roots))
		}
	}
}

func domainEndpoint(domain string) (string, string, bool) {
	raw := strings.TrimSpace(domain)
	if raw == "" {
		return "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", "", false
	}
	return u.Hostname(), net.JoinHostPort(u.Hostname(), firstNonEmpty(u.Port(), "443")), true
}

func servedCertificate(ctx context.Context, prober NetworkProber, host, address, source string, now time.Time, roots *x509.CertPool) checkResult {
	check := "served certificate " + host
	var chain []*x509.Certificate
	config := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			chain = state.PeerCertificates
			return nil
		},
	}
	err := prober.TLS(ctx, address, config)
	if err == nil && len(chain) == 0 {
		err = errNoCertificate
	}
	if err != nil {
		return checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("not read from %s: %v", address, err),
			fix: "run nullify selfhosted domains on a machine that reaches " + address}
	}

	leaf := chain[0]
	if err := leaf.VerifyHostname(host); err != nil {
		return checkResult{check: check, status: statusFail, detail: err.Error(), fix: "serve a certificate that names " + host}
	}
	if now.Before(leaf.NotBefore) {
		return checkResult{check: check, status: statusFail, detail: "the certificate is valid only from " + leaf.NotBefore.UTC().Format(time.RFC3339),
			fix: "serve a certificate that is valid now"}
	}
	result := certificateResult(check, leaf, source, now)
	if result.status != statusPass {
		return result
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
		result.status, result.detail = statusWarn, fmt.Sprintf("%s; this machine does not trust it: %v", result.detail, err)
		result.fix = "with a private CA, install the CA on each machine that opens " + host + "; otherwise serve the complete chain"
	}
	return result
}
