package integrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// ErrHostedMCPUnavailable reports that the hosted Nullify MCP server did not answer as expected.
var ErrHostedMCPUnavailable = errors.New("the hosted Nullify MCP server is not available")

// probeTimeout bounds the check of the hosted MCP server.
const probeTimeout = 5 * time.Second

// HostedMCPURL returns the URL of the hosted MCP server of the router whose API host is apiHost.
func HostedMCPURL(apiHost string) string {
	return "https://" + apiHost + "/mcp"
}

// ProbeHostedMCP reads the OAuth protected resource metadata (RFC 9728) of the hosted MCP server at mcpURL. It
// returns nil only when the server names mcpURL as its resource and names an authorization server. When the server
// is off for the deployment, it answers 404 and ProbeHostedMCP returns ErrHostedMCPUnavailable.
func ProbeHostedMCP(ctx context.Context, client *http.Client, mcpURL string) error {
	u, err := url.Parse(mcpURL)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostedMCPUnavailable, err)
	}
	metadata := u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + u.Path

	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metadata, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostedMCPUnavailable, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostedMCPUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %s", ErrHostedMCPUnavailable, metadata, resp.Status)
	}
	var doc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&doc); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrHostedMCPUnavailable, metadata, err)
	}
	if doc.Resource != mcpURL || len(doc.AuthorizationServers) == 0 {
		return fmt.Errorf("%w: %s names resource %q and %d authorization servers", ErrHostedMCPUnavailable, metadata, doc.Resource, len(doc.AuthorizationServers))
	}
	return nil
}
