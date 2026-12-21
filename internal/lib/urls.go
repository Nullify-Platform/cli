package lib

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/instance"
)

// ParseCustomerDomain accepts various forms of customer input and returns
// the canonical API host. Accepted formats:
//   - "acme" → "api.acme.nullify.ai"
//   - "acme.nullify.ai" → "api.acme.nullify.ai"
//   - "api.acme.nullify.ai" → "api.acme.nullify.ai"
//   - "app.acme.nullify.ai" (the dashboard) → "api.acme.nullify.ai"
//   - "nullify.ai", "app.nullify.ai" or "api.nullify.ai" → "api.nullify.ai"
//     (and likewise for the dev router, router.dev.nullify.ai)
//   - an input whose path ends in /api is a self-hosted install, in the
//     nullify.ai domain too; see parseSelfHosted.
//   - any other host is a self-hosted install. A host name with no dot is a
//     customer name, unless the input has a port other than 443: then it is
//     a self-hosted install, as an in-cluster host name.
func ParseCustomerDomain(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", errors.New("customer domain cannot be empty")
	}

	u, hostname, err := parseHostURL(input)
	if err != nil {
		return "", err
	}

	if hasAPIPath(u) || instance.IsSelfHosted(hostname) && (strings.Contains(hostname, ".") || inClusterAPI(u)) {
		return parseSelfHosted(u, hostname)
	}
	if strings.Contains(u.Host, ":") {
		return "", errors.New("invalid domain format: must not contain a port")
	}

	if router, ok := auth.RouterFor(hostname); ok {
		return router.AuthHost, nil
	}

	// Already a full API host
	if strings.HasPrefix(hostname, "api.") && strings.HasSuffix(hostname, ".nullify.ai") {
		return hostname, nil
	}

	// Has .nullify.ai suffix but no api. prefix. A pasted dashboard host
	// (app.acme.nullify.ai) names the same instance as its API host
	// (api.acme.nullify.ai): the two are siblings under the instance.
	if strings.HasSuffix(hostname, ".nullify.ai") {
		return "api." + strings.TrimPrefix(hostname, "app."), nil
	}

	// Just the customer name
	return "api." + hostname + ".nullify.ai", nil
}

// parseHostURL reads input as a URL, with or without a scheme, and returns it
// with its lower-case host name. Userinfo, a fragment or an invalid DNS label
// is an error, so the host checked is the host a request would reach.
func parseHostURL(input string) (*url.URL, string, error) {
	raw := input
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid domain format: %w", err)
	}
	if u.User != nil {
		return nil, "", errors.New("invalid domain format: must not contain userinfo")
	}
	if u.Fragment != "" || strings.Contains(input, "#") {
		return nil, "", errors.New("invalid domain format: must not contain a fragment")
	}

	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || len(hostname) > 253 {
		return nil, "", errors.New("invalid domain format: no host name")
	}
	for _, label := range strings.Split(hostname, ".") {
		if !validLabel(label) {
			return nil, "", fmt.Errorf("invalid domain format: %q is not a valid host name", hostname)
		}
	}
	return u, hostname, nil
}

// inClusterAPI reports whether u, whose host name has no dot, names an API
// rather than a customer: it has a port other than 443. The form
// parseSelfHosted returns for such a host keeps that port, so it reads back
// as the same install.
func inClusterAPI(u *url.URL) bool {
	port := u.Port()
	return port != "" && port != "443"
}

// hasAPIPath reports whether the path of u, without a trailing "/", ends in
// /api: the address of a self-hosted API behind a proxy prefix. The form
// parseSelfHosted returns keeps that path, so instance.IsSelfHosted reads it
// back as the same install, in the nullify.ai domain too.
func hasAPIPath(u *url.URL) bool {
	return strings.HasSuffix(strings.TrimSuffix(u.EscapedPath(), "/"), instance.SelfHostedAPIPath)
}

// parseSelfHosted returns the host of a self-hosted install in the form
// instance.APIHost serves: the authority, then the API path. The URL must
// use https and is the address of the API: without a path, or with the path
// /, the API is at the root of its host. Any other path is an API behind a
// proxy prefix and must end in /api. A pasted dashboard URL is an error, not
// a guess at where the API is.
func parseSelfHosted(u *url.URL, hostname string) (string, error) {
	if u.Scheme != "https" {
		return "", errors.New("a self-hosted install must use https")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errors.New("must not contain a query")
	}

	authority := hostname
	if port := u.Port(); port != "" && port != "443" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%q is not a valid port", port)
		}
		authority = net.JoinHostPort(hostname, port)
	}

	path := u.EscapedPath()
	switch path {
	case "", "/":
		path = "/"
	default:
		path = strings.TrimSuffix(path, "/")
	}
	if !validAPIPath(path) {
		return "", fmt.Errorf("give the address of your Nullify API (for example https://api.nullify.example.com), whose path is / or ends in %s", instance.SelfHostedAPIPath)
	}
	return authority + path, nil
}

// validAPIPath reports whether path is / or a lower-case path whose last
// segment is "api", with no empty, "." or ".." segment.
func validAPIPath(path string) bool {
	if path == "/" {
		return true
	}
	if !strings.HasSuffix(path, instance.SelfHostedAPIPath) {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for _, c := range segment {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' && c != '~' {
				return false
			}
		}
	}
	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// SanitizeNullifyHost cleans a host string and returns the form the CLI
// stores it in: the bare form of a nullify.ai instance (e.g.
// "acme.nullify.ai", without "api."), or the authority and API path of a
// self-hosted install (e.g. "api.nullify.example.com/").
func SanitizeNullifyHost(nullifyHost string) (string, error) {
	apiHost, err := ParseCustomerDomain(nullifyHost)
	if err != nil {
		return "", err
	}
	return instance.Key(apiHost), nil
}
