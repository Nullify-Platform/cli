package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
)

const maxResponseBytes = 10 << 20

// DoRaw sends an HTTP request to path under the client's API base URL without
// following redirects, enforcing BearerAllowed, preserving multi-value query
// parameters without overwriting DefaultParams, bounding response reads to
// 10 MiB, and mapping non-2xx responses through apierror.
func (c *Client) DoRaw(
	ctx context.Context,
	method, path string,
	query url.Values,
	body []byte,
	contentType string,
) (int, []byte, http.Header, error) {
	endpoint, route, err := c.buildRequestURL(path, query)
	if err != nil {
		return 0, nil, nil, err
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}

	c.SetBearer(req)
	req.Header.Set("User-Agent", "Nullify-CLI/"+Version)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	resp, err := c.noRedirectHTTPClient().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, nil, resp.Header.Clone(), apierror.HandleErrorForRoute(resp, route)
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return resp.StatusCode, nil, resp.Header.Clone(), err
	}

	return resp.StatusCode, respBody, resp.Header.Clone(), nil
}

// DoJSON marshals reqBody (when non-nil) as JSON, executes the request via
// DoRaw, and decodes any non-empty JSON response body into out (when non-nil).
func (c *Client) DoJSON(
	ctx context.Context,
	method, path string,
	query url.Values,
	reqBody any,
	out any,
) error {
	var body []byte
	var contentType string
	if reqBody != nil {
		var err error
		body, err = json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request for %s: %w", path, err)
		}
		contentType = "application/json"
	}

	_, respBody, _, err := c.DoRaw(ctx, method, path, query, body, contentType)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(respBody)) == 0 {
		return nil
	}
	if err := json.Unmarshal(respBody, out); err != nil {
		return fmt.Errorf("decode response from %s: %w", path, err)
	}
	return nil
}

// SetBearer adds the client's token to req when req goes to the API that the
// client was built for: the same https host and port and, for a self-hosted
// install, a path below its API path. Any other request stays without it.
func (c *Client) SetBearer(req *http.Request) {
	if c.Token != "" && client.BearerAllowed(c.effectiveHost(), req) {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

func (c *Client) effectiveHost() string {
	if c.host != "" {
		return c.host
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		return u.Host + p
	}
	return u.Host
}

func (c *Client) noRedirectHTTPClient() *http.Client {
	var hc http.Client
	if c.HTTPClient != nil {
		hc = *c.HTTPClient
	} else {
		hc.Timeout = client.HTTPTimeout()
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &hc
}

func (c *Client) buildRequestURL(path string, query url.Values) (string, string, error) {
	rawEndpoint := strings.TrimRight(c.BaseURL, "/") + path
	u, err := url.Parse(rawEndpoint)
	if err != nil {
		return "", "", fmt.Errorf("parse request url for %s: %w", path, err)
	}

	fullQuery := u.Query()
	defaultKeys := make(map[string]struct{}, len(c.DefaultParams))
	for k, v := range c.DefaultParams {
		if v == "" {
			continue
		}
		defaultKeys[k] = struct{}{}
		if !fullQuery.Has(k) {
			fullQuery.Add(k, v)
		}
	}
	for k, vals := range query {
		if _, protected := defaultKeys[k]; protected {
			continue
		}
		for _, v := range vals {
			fullQuery.Add(k, v)
		}
	}
	u.RawQuery = fullQuery.Encode()

	route := path
	if idx := strings.IndexByte(route, '?'); idx >= 0 {
		route = route[:idx]
	}
	return u.String(), route, nil
}
