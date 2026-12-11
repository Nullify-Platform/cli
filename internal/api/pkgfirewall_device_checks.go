package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/nullify-platform/cli/internal/api/models"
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

	resp, err := c.do(ctx, "POST", c.scopedURL("/pkgfirewall/devices/checks", models.RequestScope{}), bytes.NewReader(data))
	if err != nil {
		return err
	}

	if err := json.Unmarshal(resp, out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}
