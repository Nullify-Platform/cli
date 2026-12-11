package integrate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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

// ProbeHostedMCP checks whether the hosted Nullify MCP server answers at mcpURL. It sends an MCP initialize request
// with no credentials. A hosted server that is on refuses it with 401 and a WWW-Authenticate header that names its
// OAuth protected resource metadata (RFC 9728, resource_metadata), and then ProbeHostedMCP returns nil. Any other
// answer (404 while the server is off, a self-hosted instance, no network) returns ErrHostedMCPUnavailable with the
// answer it got, so the caller can use the local server and say why.
func ProbeHostedMCP(ctx context.Context, client *http.Client, mcpURL string) error {
	u, err := url.Parse(mcpURL)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("%w: %q is not an http or https URL", ErrHostedMCPUnavailable, mcpURL)
	}

	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpURL, strings.NewReader(probeRequest))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostedMCPUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHostedMCPUnavailable, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	challenge := strings.Join(resp.Header.Values("WWW-Authenticate"), ", ")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(challenge, "resource_metadata=") {
		return fmt.Errorf("%w: POST %s answered %s with no OAuth resource metadata", ErrHostedMCPUnavailable, mcpURL, resp.Status)
	}
	return nil
}

// probeRequest is the MCP initialize request that ProbeHostedMCP sends.
const probeRequest = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nullify-cli","version":"probe"}}}`
