package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

// ReportPkgFirewallDeviceCheck sends POST /pkgfirewall/devices/checks with body as JSON and decodes the response into
// out. Nullify takes the owner of the report from the sign-in and refuses an API token. The published package
// firewall spec does not list the route yet, so the generated client has no method for it. Replace this method with
// the generated one when make generate-api brings the route in.
func (c *Client) ReportPkgFirewallDeviceCheck(ctx context.Context, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal body: %w", err)
	}

	resp, err := c.do(ctx, "POST", c.defaultURL("/pkgfirewall/devices/checks"), bytes.NewReader(data))
	if err != nil {
		return err
	}

	if err := json.Unmarshal(resp, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// defaultURL is path on the API with the client's default parameters as its
// query.
func (c *Client) defaultURL(path string) string {
	query := url.Values{}
	for k, v := range c.DefaultParams {
		query.Set(k, v)
	}
	if len(query) == 0 {
		return c.BaseURL + path
	}
	return c.BaseURL + path + "?" + query.Encode()
}
