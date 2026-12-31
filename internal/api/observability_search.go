package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/nullify-platform/cli/internal/api/models"
)

// SearchObservabilityInput queries logs, traces, services, or a single trace by ID
// on a connected observability provider.
type SearchObservabilityInput struct {
	ConnectionID         string
	GithubInstallationID *int64
	End                  string
	Query                string
	Signal               string
	Start                string
	TraceID              string
	models.RequestScope
}

// SearchObservability executes POST /admin/integrations/connections/{connectionId}/observability/search
// with optional traceId support for single-trace lookups.
func (c *Client) SearchObservability(ctx context.Context, in SearchObservabilityInput) (*models.EndpointsAdminSearchObservabilityOutput, error) {
	path := "/admin/integrations/connections/" + url.PathEscape(in.ConnectionID) + "/observability/search"

	query := url.Values{}
	for k, v := range c.DefaultParams {
		query.Set(k, v)
	}
	if in.GithubInstallationID != nil {
		query.Set("githubInstallationId", strconv.FormatInt(*in.GithubInstallationID, 10))
	}
	in.RequestScope.AddTo(query)

	fullURL := fmt.Sprintf("%s%s", c.BaseURL, path)
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	bodyBytes, err := json.Marshal(struct {
		End     string `json:"end"`
		Query   string `json:"query"`
		Signal  string `json:"signal"`
		Start   string `json:"start"`
		TraceID string `json:"traceId,omitempty"`
	}{
		End:     in.End,
		Query:   in.Query,
		Signal:  in.Signal,
		Start:   in.Start,
		TraceID: in.TraceID,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}

	data, err := c.do(ctx, http.MethodPost, fullURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}

	var out models.EndpointsAdminSearchObservabilityOutput
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}
