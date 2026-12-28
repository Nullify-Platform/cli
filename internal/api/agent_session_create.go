package api

import (
	"context"

	"github.com/nullify-platform/cli/internal/api/models"
)

// CreateAgentSessionOptions sets the sandbox size and browser profile for an agent session.
type CreateAgentSessionOptions struct {
	CreateManagerAgentSessionsInput
	Size          *string `json:"size,omitempty"`
	ChromeProfile *string `json:"chromeProfile,omitempty"`
}

// CreateAgentSession starts an agent session with the requested sandbox options.
func (c *Client) CreateAgentSession(ctx context.Context, in CreateAgentSessionOptions) (*models.EndpointsAgentSession, error) {
	request := in.CreateManagerAgentSessionsInput
	if in.Size != nil {
		request.SizeTier = in.Size
	}
	if in.ChromeProfile != nil {
		request.ChromeProfile = in.ChromeProfile
	}

	return c.CreateManagerAgentSessions(ctx, request)
}
