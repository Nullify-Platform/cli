package operator

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// NetworkProber makes the network checks of setup from this machine: names,
// TLS endpoints, PostgreSQL and HTTP services.
type NetworkProber interface {
	// LookupHost returns the addresses of host.
	LookupHost(ctx context.Context, host string) ([]string, error)
	// TLS connects to address and completes a TLS handshake with config.
	TLS(ctx context.Context, address string, config *tls.Config) error
	// PostgresTLS connects to the PostgreSQL server at address, asks it for
	// TLS and completes the handshake with config.
	PostgresTLS(ctx context.Context, address string, config *tls.Config) error
	// Get sends GET url and returns the status code.
	Get(ctx context.Context, url string) (int, error)
}

// probeTimeout bounds each network check of setup.
const probeTimeout = 10 * time.Second

// network returns the NetworkProber of the build.
func (s *settings) network() NetworkProber {
	return s.opts.network()
}

func (o Options) network() NetworkProber {
	if o.Network != nil {
		return o.Network
	}
	return netProber{}
}

// netProber is the NetworkProber of the public build.
type netProber struct{}

func (netProber) LookupHost(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (netProber) TLS(ctx context.Context, address string, config *tls.Config) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	dialer := &tls.Dialer{Config: config}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

// sslRequest is the PostgreSQL SSLRequest message: length 8, code 80877103.
var sslRequest = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)

func (netProber) PostgresTLS(ctx context.Context, address string, config *tls.Config) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(sslRequest); err != nil {
		return fmt.Errorf("send the TLS request: %w", err)
	}
	answer := make([]byte, 1)
	if _, err := io.ReadFull(conn, answer); err != nil {
		return fmt.Errorf("read the answer to the TLS request: %w", err)
	}
	if answer[0] != 'S' {
		return errors.New("the server does not accept TLS")
	}
	client := tls.Client(conn, config)
	return client.HandshakeContext(ctx)
}

func (netProber) Get(ctx context.Context, url string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}
