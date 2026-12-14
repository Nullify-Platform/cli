package release

import (
	"context"
	"net/http"
	"strings"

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
	options := []remote.Option{remote.WithContext(ctx), remote.WithAuth(auth)}
	if r.Transport != nil {
		options = append(options, remote.WithTransport(r.Transport))
	}
	return options
}
