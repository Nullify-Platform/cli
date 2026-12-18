// Package mcpremote relays an MCP client that speaks stdio to the hosted
// Nullify MCP server. It signs in to that server as its own OAuth client.
package mcpremote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// DefaultURL is the hosted Nullify MCP server.
const DefaultURL = "https://mcp.nullify.ai/mcp"

const maxMetadataBytes = 1 << 20

// HostPolicy returns an error for a URL that must not receive the user's
// tokens or sign-in.
type HostPolicy func(*url.URL) error

// NullifyHosts accepts https URLs on nullify.ai and its subdomains only.
func NullifyHosts(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("%s must use https", u.Redacted())
	}
	if u.User != nil {
		return fmt.Errorf("%s must not carry user information", u.Redacted())
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("%s must use the default https port", u.Redacted())
	}
	host := strings.ToLower(u.Hostname())
	if host != "nullify.ai" && !strings.HasSuffix(host, ".nullify.ai") {
		return fmt.Errorf("%s is not a Nullify host (nullify.ai)", u.Redacted())
	}
	return nil
}

// ParseServerURL parses the hosted server URL and checks it against allowed.
func ParseServerURL(raw string, allowed HostPolicy) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid MCP server URL %q", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("MCP server URL %s must not have a query or fragment", u.Redacted())
	}
	if err := allowed(u); err != nil {
		return nil, err
	}
	return u, nil
}

type protectedResource struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

type authServer struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	IssParameterSupported             bool     `json:"authorization_response_iss_parameter_supported"`
}

// discover reads the server's protected resource metadata (RFC 9728) and
// its authorization server's metadata (RFC 8414), and refuses metadata that
// would send the sign-in or tokens anywhere the policy does not allow.
func (c *Client) discover(ctx context.Context) (*authServer, error) {
	var resource protectedResource
	if err := c.getJSON(ctx, wellKnown(c.Server, "oauth-protected-resource", c.Server.Path), &resource); err != nil {
		root := wellKnown(c.Server, "oauth-protected-resource", "")
		if errors.Is(err, errNotFound) {
			err = c.getJSON(ctx, root, &resource)
		}
		if err != nil {
			return nil, fmt.Errorf("read the MCP server's sign-in metadata: %w", err)
		}
	}
	if strings.TrimSuffix(resource.Resource, "/") != strings.TrimSuffix(c.Server.String(), "/") {
		return nil, fmt.Errorf("the MCP server's metadata names resource %q, not %s", resource.Resource, c.Server.Redacted())
	}
	if len(resource.AuthorizationServers) == 0 {
		return nil, errors.New("the MCP server's metadata names no authorization server")
	}

	issuer, err := url.Parse(resource.AuthorizationServers[0])
	if err != nil || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, fmt.Errorf("invalid authorization server %q", resource.AuthorizationServers[0])
	}
	if err := c.Allowed(issuer); err != nil {
		return nil, fmt.Errorf("authorization server refused: %w", err)
	}

	var server authServer
	if err := c.getJSON(ctx, wellKnown(issuer, "oauth-authorization-server", issuer.Path), &server); err != nil {
		return nil, fmt.Errorf("read the authorization server's metadata: %w", err)
	}
	if server.Issuer != issuer.String() {
		return nil, fmt.Errorf("authorization server metadata names issuer %q, not %s", server.Issuer, issuer)
	}
	if !slices.Contains(server.CodeChallengeMethodsSupported, "S256") {
		return nil, errors.New("authorization server does not support PKCE with S256")
	}
	if len(server.TokenEndpointAuthMethodsSupported) > 0 && !slices.Contains(server.TokenEndpointAuthMethodsSupported, "none") {
		return nil, errors.New("authorization server does not accept public clients")
	}
	for name, endpoint := range map[string]string{
		"authorization": server.AuthorizationEndpoint,
		"token":         server.TokenEndpoint,
		"registration":  server.RegistrationEndpoint,
	} {
		u, err := url.Parse(endpoint)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("authorization server metadata has an invalid %s endpoint", name)
		}
		if !strings.EqualFold(u.Host, issuer.Host) || u.Scheme != issuer.Scheme {
			return nil, fmt.Errorf("authorization server %s endpoint %s is not on %s", name, u.Redacted(), issuer.Host)
		}
	}
	return &server, nil
}

// wellKnown inserts /.well-known/<name> between the host and path of u.
func wellKnown(u *url.URL, name, path string) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/.well-known/" + name + strings.TrimSuffix(path, "/")}).String()
}

var errNotFound = errors.New("not found")

func (c *Client) getJSON(ctx context.Context, target string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%s: %w", target, errNotFound)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("%s returned HTTP %d", target, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxMetadataBytes)).Decode(out); err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	return nil
}
