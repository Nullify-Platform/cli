// Package toolchain selects and verifies tools allowed by the device policy.
package toolchain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	maxCatalog  = 4 << 20
	maxArtifact = 512 << 20
)

var (
	toolName     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	versionName  = regexp.MustCompile(`^[0-9][A-Za-z0-9._+-]{0,63}$`)
	digestName   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	platformName = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	errCatalog   = errors.New("invalid tool catalogue, signing key or artifact metadata")
)

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type catalog struct {
	SchemaVersion int        `json:"schemaVersion"`
	Gateway       string     `json:"gateway"`
	IssuedAt      time.Time  `json:"issuedAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	Artifacts     []artifact `json:"artifacts"`
}

type artifact struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// newHTTPClient uses the proxy and the certificate authorities of the CLI. Call it after client.TrustCABundle.
func newHTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	}
	transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	transport.DisableCompression = true
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = 15 * time.Second

	return &http.Client{
		Timeout:       5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     transport,
	}
}

func (m *Manager) get(ctx context.Context, address string, maxBytes int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errCatalog
	}
	resp, err := m.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("cannot contact the managed tool catalogue: %w", err)
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxBytes || resp.Header.Get("Content-Encoding") != "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("unexpected tool download response (HTTP %d)", resp.StatusCode)
	}
	return resp.Body, nil
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errCatalog
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errCatalog
	}
	return nil
}

func (m *Manager) loadCatalog(ctx context.Context) (catalog, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	body, err := m.get(ctx, m.guard.ToolCatalog, maxCatalog)
	if err != nil {
		return catalog{}, err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, maxCatalog+1))
	if err != nil || len(b) > maxCatalog {
		return catalog{}, errCatalog
	}
	var env envelope
	if strictJSON(b, &env) != nil || !ed25519.Verify(m.key, env.Payload, env.Signature) {
		return catalog{}, errors.New("tool catalogue signature verification failed")
	}
	var c catalog
	if strictJSON(env.Payload, &c) != nil || c.SchemaVersion != 1 || c.Gateway != m.guard.PackageGateway || len(c.Artifacts) == 0 {
		return catalog{}, errCatalog
	}
	now := time.Now()
	if c.IssuedAt.After(now) || !c.ExpiresAt.After(now) || c.ExpiresAt.Sub(c.IssuedAt) > 24*time.Hour {
		return catalog{}, errors.New("tool catalogue is expired or has an invalid validity period")
	}
	origin, _ := url.Parse(m.guard.ToolCatalog)
	seen := map[[4]string]bool{}
	for _, a := range c.Artifacts {
		key := [4]string{a.Name, a.Version, a.OS, a.Arch}
		u, err := url.Parse(a.URL)
		if seen[key] || !toolName.MatchString(a.Name) || !versionName.MatchString(a.Version) || !platformName.MatchString(a.OS) || !platformName.MatchString(a.Arch) ||
			a.Size < 1 || a.Size > maxArtifact || !digestName.MatchString(a.SHA256) || err != nil || u.Scheme != "https" || u.Host != origin.Host ||
			u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !strings.HasPrefix(u.Path, "/") {
			return catalog{}, errCatalog
		}
		seen[key] = true
	}
	return c, nil
}
