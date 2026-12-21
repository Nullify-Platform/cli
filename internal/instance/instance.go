// Package instance maps a host, as the CLI stores it, to the Nullify API that
// serves it.
//
// A host in the nullify.ai domain with no API path is a Nullify-hosted
// instance. Its API is at api.<instance> and its dashboard at app.<instance>.
// The CLI stores it in the bare form, for example acme.nullify.ai.
//
// Any other host is a self-hosted install: a host outside the nullify.ai
// domain, or a host in that domain whose API path ends in /api, for example
// acme.example.nullify.ai/api. The CLI stores it as the API base
// URL without the scheme: the authority and the API path, for example
// api.nullify.example.com/ for an API at the root of its own host, or
// tools.example.com/nullify/api for an API behind a proxy prefix. The path
// is "/" for an API at the root of its host and never ends in "/" otherwise.
package instance

import (
	"net"
	"net/url"
	"strings"
)

// SaaSDomain is the domain of the instances that Nullify hosts.
const SaaSDomain = "nullify.ai"

// SelfHostedAPIPath is the last part of the API path of a self-hosted install
// whose API is behind a proxy prefix.
const SelfHostedAPIPath = "/api"

// IsSelfHosted reports whether host names a self-hosted install: a host
// outside the nullify.ai domain, or a host whose path ends in /api.
func IsSelfHosted(host string) bool {
	h := hostname(host)
	if h == "" {
		return false
	}
	return h != SaaSDomain && !strings.HasSuffix(h, "."+SaaSDomain) || hasAPIPath(host)
}

// APIHost returns the API of host without the scheme: api.<instance> for a
// Nullify-hosted instance, and host itself for a self-hosted install.
func APIHost(host string) string {
	if IsSelfHosted(host) || strings.HasPrefix(host, "api.") {
		return host
	}
	return "api." + host
}

// Key returns the form of host that the CLI stores logins and settings under:
// the bare instance for a Nullify-hosted instance, whether or not host starts
// with "api.", and host itself for a self-hosted install.
func Key(host string) string {
	if IsSelfHosted(host) {
		return host
	}
	return strings.TrimPrefix(host, "api.")
}

// BaseURL returns the https URL that the API paths of host are appended to.
func BaseURL(host string) string {
	return "https://" + strings.TrimSuffix(APIHost(host), "/")
}

// Authority returns the host and port of the API of host, in lower case and
// without the default https port.
func Authority(host string) string {
	authority, _ := split(APIHost(host))
	return strings.TrimSuffix(strings.ToLower(authority), ":443")
}

// IsAPIOrigin reports whether u is an https URL on the API of host: the same
// authority and, for a self-hosted install, a path under its API path with no
// "." or ".." segment, which a proxy could resolve to outside that path.
func IsAPIOrigin(host string, u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	if strings.TrimSuffix(strings.ToLower(u.Host), ":443") != Authority(host) {
		return false
	}
	if !IsSelfHosted(host) {
		return true
	}

	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	_, path := split(host)
	return path == "/" || u.Path == path || strings.HasPrefix(u.Path, path+"/")
}

// DashboardURL returns the web app of host. A Nullify-hosted instance serves
// it at app.<instance>. A self-hosted install serves it at <domain> for an API
// at the root of an api.<domain> host, as the Helm chart routes it, and
// otherwise at the origin of its API with the API path removed.
func DashboardURL(host string) string {
	if !IsSelfHosted(host) {
		return "https://app." + Key(host)
	}

	authority, path := split(host)
	if path == "/" {
		return "https://" + strings.TrimPrefix(authority, "api.")
	}
	return "https://" + authority + strings.TrimSuffix(path, SelfHostedAPIPath)
}

// split returns the authority of host and its path, "/" when it has none.
func split(host string) (authority, path string) {
	authority, path, found := strings.Cut(host, "/")
	if !found {
		return authority, "/"
	}
	return authority, "/" + path
}

// hasAPIPath reports whether the path in host, without a trailing "/", ends
// in /api.
func hasAPIPath(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if _, rest, found := strings.Cut(h, "://"); found {
		h = rest
	}
	if i := strings.IndexAny(h, "?#"); i >= 0 {
		h = h[:i]
	}
	_, path, found := strings.Cut(h, "/")
	if !found {
		return false
	}
	return strings.HasSuffix("/"+strings.TrimSuffix(path, "/"), SelfHostedAPIPath)
}

// hostname returns the lower-case host name in host, without a scheme, port
// or path.
func hostname(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if _, rest, found := strings.Cut(h, "://"); found {
		h = rest
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if name, _, err := net.SplitHostPort(h); err == nil {
		return name
	}
	return h
}
