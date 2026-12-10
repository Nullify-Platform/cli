package client

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
)

// ErrNoCertificates reports a CA bundle that holds no PEM certificate.
var ErrNoCertificates = errors.New("the CA bundle holds no PEM certificate")

// TrustCABundle adds the PEM certificates in path to the certificate
// authorities that http.DefaultTransport trusts, next to the system ones.
// Every request of the CLI goes through that transport, so a self-hosted
// install behind a private certificate authority is reachable. Call it before
// the first request.
func TrustCABundle(path string) error {
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("use CA bundle %s: the default HTTP transport is a %T, not an *http.Transport", path, http.DefaultTransport)
	}
	return addCABundle(transport, path)
}

// addCABundle makes transport trust the certificates in path in addition to
// the system certificate authorities.
func addCABundle(transport *http.Transport, path string) error {
	pem, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read CA bundle: %w", err)
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return fmt.Errorf("load the system certificate authorities: %w", err)
	}
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("%s: %w", path, ErrNoCertificates)
	}

	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if transport.TLSClientConfig != nil {
		config = transport.TLSClientConfig.Clone()
	}
	config.RootCAs = roots
	transport.TLSClientConfig = config
	return nil
}
