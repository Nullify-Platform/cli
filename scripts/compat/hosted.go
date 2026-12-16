package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"

	climcp "github.com/nullify-platform/cli/internal/mcp"
)

const (
	hostedTokenEnv = "NULLIFY_MCP_TOKEN"
	targetHosted   = "hosted"
)

var errMissingHostedToken = errors.New("--mcp-url requires " + hostedTokenEnv)

// parseHostedURL accepts an https URL, or an http URL on a loopback host. It
// refuses user info, a query and a fragment, so that the URL in the report
// holds no secret.
func parseHostedURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("--mcp-url: %w", err)
	}
	switch {
	case u.Host == "":
		return nil, errors.New("--mcp-url must be an absolute URL with a host")
	case u.User != nil:
		return nil, errors.New("--mcp-url must not hold user info")
	case u.RawQuery != "" || u.ForceQuery:
		return nil, errors.New("--mcp-url must not hold a query")
	case u.Fragment != "" || u.RawFragment != "":
		return nil, errors.New("--mcp-url must not hold a fragment")
	case u.Scheme == "https":
		return u, nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return u, nil
	}
	return nil, errors.New("--mcp-url must use https, or http on a loopback host")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hostedTransport adds the bearer token to requests for the hosted server's
// origin only, and keeps the status of the last HTTP response, because the
// MCP client reports some error statuses only as a transport error.
type hostedTransport struct {
	next   http.RoundTripper
	origin *url.URL
	token  string
	status atomic.Int32
}

func (t *hostedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == t.origin.Scheme && req.URL.Host == t.origin.Host {
		req = req.Clone(req.Context())
		req.Header.Set("Authorization", "Bearer "+t.token)
	}
	resp, err := t.next.RoundTrip(req)
	if err == nil {
		t.status.Store(int32(resp.StatusCode))
	}
	return resp, err
}

// checkHostedMCP connects to the MCP server at u over Streamable HTTP with the
// token as a bearer token, and runs the same checks as for the CLI's server.
// The token goes to the origin of u only, and redirects are not followed.
// Each result has the hosted target.
func checkHostedMCP(ctx context.Context, u *url.URL, snapshot []climcp.ToolEntry, token string, timeout time.Duration, base http.RoundTripper, fixtures mcpReadFixtures) []Result {
	if base == nil {
		base = http.DefaultTransport
	}
	hosted := &hostedTransport{next: base, origin: u, token: token}
	httpClient := &http.Client{
		Transport: hosted,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	results, err := connectHosted(ctx, u, httpClient, snapshot, token, timeout, fixtures)
	if err != nil {
		status := int(hosted.status.Load())
		if status < http.StatusMultipleChoices {
			status = 0
		}
		results = append(results, Result{
			Name:       u.String(),
			Kind:       kindMCPSurface,
			Status:     statusFail,
			HTTPStatus: status,
			Error:      hostedError(status, err, token),
		})
	}
	for i := range results {
		results[i].Target = targetHosted
	}
	return results
}

func connectHosted(ctx context.Context, u *url.URL, httpClient *http.Client, snapshot []climcp.ToolEntry, token string, timeout time.Duration, fixtures mcpReadFixtures) ([]Result, error) {
	c, err := client.NewStreamableHttpClient(u.String(),
		transport.WithHTTPBasicClient(httpClient),
		transport.WithHTTPTimeout(timeout),
	)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	if err := c.Start(ctx); err != nil {
		return nil, err
	}
	return checkMCP(ctx, c, snapshot, token, timeout, fixtures)
}

func hostedError(status int, err error, token string) string {
	switch status {
	case http.StatusUnauthorized:
		return "the hosted MCP server refused the token (HTTP 401): sign in again for a new token"
	case http.StatusForbidden:
		return "the hosted MCP server denied access (HTTP 403)"
	}
	if status >= http.StatusMultipleChoices && status < http.StatusBadRequest {
		return fmt.Sprintf("the hosted MCP server redirected (HTTP %d); redirects are not followed", status)
	}
	return sanitize(err.Error(), token)
}
