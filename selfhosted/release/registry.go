package release

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Registry is an OCI registry and the login to use with it.
type Registry struct {
	// Host is the registry host, with a port when it is not 443.
	Host string
	// Auth is the login. Nil means anonymous.
	Auth authn.Authenticator
	// Insecure allows plain HTTP. Use it only for a registry on a trusted local network.
	Insecure bool
	// Transport replaces the default HTTP transport, for a proxy or a private CA.
	Transport http.RoundTripper
}

// RegistryFromToken returns the registry and the login of a registry token.
func RegistryFromToken(token RegistryToken) Registry {
	return Registry{
		Host: token.Registry,
		Auth: authn.FromConfig(authn.AuthConfig{Username: token.Username, Password: token.Password}),
	}
}

// Repository returns the repository at path of the registry.
func (r Registry) Repository(path string) (name.Repository, error) {
	return name.NewRepository(r.Host+"/"+strings.TrimPrefix(path, "/"), r.NameOptions()...)
}

// NameOptions returns the options to parse references of the registry.
func (r Registry) NameOptions() []name.Option {
	options := []name.Option{name.StrictValidation}
	if r.Insecure {
		options = append(options, name.Insecure)
	}
	return options
}

// RemoteOptions returns the options to call the registry.
func (r Registry) RemoteOptions(ctx context.Context) []remote.Option {
	auth := r.Auth
	if auth == nil {
		auth = authn.Anonymous
	}
	transport := r.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	options := []remote.Option{remote.WithContext(ctx), remote.WithAuth(auth), remote.WithTransport(transport)}
	return options
}

// loginMargin is the time before the end of a login at which a new one is
// due, and loginRetry the time between two tries while the old one works.
const (
	loginMargin = 5 * time.Minute
	loginRetry  = 30 * time.Second
)

// SourceRegistry returns the release registry of m with a login that renews
// itself: before it ends, and once for a read that the registry refuses with
// HTTP 401 or 403. A copy can so take longer than one login lives. ctx bounds
// the renewals.
func (c *Channel) SourceRegistry(ctx context.Context, m *Manifest) (Registry, error) {
	login := &renewingLogin{now: c.now, renew: func() (RegistryToken, error) { return c.Client.RegistryToken(ctx) }}
	token, err := login.renew()
	if err != nil {
		return Registry{}, err
	}
	if err := checkRegistry(m, token.Registry); err != nil {
		return Registry{}, err
	}
	login.set(token)

	toRegistry := c.Registry
	if toRegistry == nil {
		toRegistry = RegistryFromToken
	}
	registry := toRegistry(token)
	login.inner = registry.Transport
	if login.inner == nil {
		login.inner = http.DefaultTransport
	}
	registry.Auth, registry.Transport = login, login
	return registry, nil
}

// renewingLogin is the login of a registry and the transport that calls it.
type renewingLogin struct {
	renew func() (RegistryToken, error)
	now   func() time.Time
	inner http.RoundTripper

	mu      sync.Mutex
	token   RegistryToken
	renewAt time.Time
}

func (l *renewingLogin) set(token RegistryToken) {
	l.token, l.renewAt = token, time.Time{}
	if !token.ExpiresAt.IsZero() {
		l.renewAt = token.ExpiresAt.Add(-min(loginMargin, token.ExpiresAt.Sub(l.now())/4))
	}
}

// Authorization returns the login, and first renews one that ends soon. While
// the old login still works, a failed renewal is tried again later.
func (l *renewingLogin) Authorization() (*authn.AuthConfig, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if now := l.now(); !l.renewAt.IsZero() && !now.Before(l.renewAt) {
		token, err := l.renew()
		switch {
		case err == nil:
			l.set(token)
		case now.Before(l.token.ExpiresAt):
			l.renewAt = now.Add(loginRetry)
		default:
			return nil, fmt.Errorf("the registry login ended and a new one failed: %w", err)
		}
	}
	return &authn.AuthConfig{Username: l.token.Username, Password: l.token.Password}, nil
}

// RoundTrip sends a read again with a new login when the registry refuses the
// old one.
func (l *renewingLogin) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := l.inner.RoundTrip(request)
	if err != nil || response.StatusCode != http.StatusUnauthorized && response.StatusCode != http.StatusForbidden {
		return response, err
	}
	username, password, ok := request.BasicAuth()
	if !ok || request.Method != http.MethodGet && request.Method != http.MethodHead {
		return response, nil
	}
	_ = response.Body.Close()

	token, err := l.replace(username, password)
	if err != nil {
		return nil, fmt.Errorf("the registry refused the login with HTTP %d and a new login failed: %w", response.StatusCode, err)
	}
	again := request.Clone(request.Context())
	again.SetBasicAuth(token.Username, token.Password)
	return l.inner.RoundTrip(again)
}

// replace returns a login that is not the refused one. Another request can
// have renewed it already.
func (l *renewingLogin) replace(username, password string) (RegistryToken, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.token.Username != username || l.token.Password != password {
		return l.token, nil
	}
	token, err := l.renew()
	if err != nil {
		return RegistryToken{}, err
	}
	l.set(token)
	return token, nil
}
