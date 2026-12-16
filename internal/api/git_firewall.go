package api

import (
	"bytes"
	"context"
	"net/http"
)

// PostGitFirewallRequest submits or consumes a one-use approval in the current tenant.
func (c *Client) PostGitFirewallRequest(ctx context.Context, body []byte, consume bool) ([]byte, error) {
	endpoint := "/admin/git-firewall/requests"
	if consume {
		endpoint += "/consume"
	}
	client := *c
	hc := *c.HTTPClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.HTTPClient = &hc
	return client.do(ctx, http.MethodPost, c.defaultParamsURL(endpoint), bytes.NewReader(body))
}
