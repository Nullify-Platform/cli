package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"

	"github.com/nullify-platform/cli/internal/api/models"
)

// CreateAgentSessionOptions extends CreateManagerAgentSessionsInput with
// optional fields accepted by newer Nullify servers before the next spec sync.
type CreateAgentSessionOptions struct {
	CreateManagerAgentSessionsInput
	Size          *string `json:"size,omitempty"`
	ChromeProfile *string `json:"chromeProfile,omitempty"`
}

// CreateAgentSession posts to /manager/agent-sessions including optional
// sandbox size and Chrome profile fields when set.
func (c *Client) CreateAgentSession(ctx context.Context, in CreateAgentSessionOptions) (*models.EndpointsAgentSession, error) {
	if in.Size == nil && in.ChromeProfile == nil {
		return c.CreateManagerAgentSessions(ctx, in.CreateManagerAgentSessionsInput)
	}
	path := "/manager/agent-sessions"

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
		AgentBackend     string                              `json:"agentBackend"`
		Branch           *string                             `json:"branch,omitempty"`
		BudgetLimitCents *int64                              `json:"budgetLimitCents,omitempty"`
		ChromeProfile    *string                             `json:"chromeProfile,omitempty"`
		ControlID        *string                             `json:"controlId,omitempty"`
		Cwd              *string                             `json:"cwd,omitempty"`
		HostID           *string                             `json:"hostId,omitempty"`
		HostKind         string                              `json:"hostKind"`
		Mode             string                              `json:"mode"`
		Model            *string                             `json:"model,omitempty"`
		Origin           *models.EndpointsAgentSessionOrigin `json:"origin,omitempty"`
		Prompt           string                              `json:"prompt"`
		RepoName         *string                             `json:"repoName,omitempty"`
		RepositoryID     *string                             `json:"repositoryId,omitempty"`
		Size             *string                             `json:"size,omitempty"`
		Title            *string                             `json:"title,omitempty"`
		TokenSource      *string                             `json:"tokenSource,omitempty"`
		TtlSeconds       *int32                              `json:"ttlSeconds,omitempty"`
	}{
		AgentBackend:     in.AgentBackend,
		Branch:           in.Branch,
		BudgetLimitCents: in.BudgetLimitCents,
		ChromeProfile:    in.ChromeProfile,
		ControlID:        in.ControlID,
		Cwd:              in.Cwd,
		HostID:           in.HostID,
		HostKind:         in.HostKind,
		Mode:             in.Mode,
		Model:            in.Model,
		Origin:           in.Origin,
		Prompt:           in.Prompt,
		RepoName:         in.RepoName,
		RepositoryID:     in.RepositoryID,
		Size:             in.Size,
		Title:            in.Title,
		TokenSource:      in.TokenSource,
		TtlSeconds:       in.TtlSeconds,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal body: %w", err)
	}
	data, err := c.do(ctx, "POST", fullURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	var out models.EndpointsAgentSession
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return &out, nil
}
