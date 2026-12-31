package api

import (
	"context"
	"net/http"
	"net/url"

	"github.com/nullify-platform/cli/internal/api/models"
)

// CallerAccess describes the authenticated caller's role, persona, permissions, and team memberships.
type CallerAccess struct {
	UserID           string   `json:"userId"`
	UserCanonicalID  string   `json:"userCanonicalId,omitempty"`
	Role             string   `json:"role,omitempty"`
	UserType         string   `json:"userType,omitempty"`
	Permissions      []string `json:"permissions,omitempty"`
	TeamIDs          []string `json:"teamIds,omitempty"`
	LeadTeamIDs      []string `json:"leadTeamIds,omitempty"`
	TeamScopeEnabled bool     `json:"teamScopeEnabled,omitempty"`
}

// SetCallerUserTypeOutput is the response from PUT /admin/access/me/user-type.
type SetCallerUserTypeOutput struct {
	UserID   string `json:"userId"`
	UserType string `json:"userType"`
}

// GetCallerAccess returns the authenticated caller's access profile from GET /admin/access/me.
func (c *Client) GetCallerAccess(ctx context.Context) (*CallerAccess, error) {
	var out CallerAccess
	if err := c.DoJSON(ctx, http.MethodGet, "/admin/access/me", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetCallerUserType updates the authenticated caller's canonical userType via PUT /admin/access/me/user-type.
func (c *Client) SetCallerUserType(ctx context.Context, userType string) (*SetCallerUserTypeOutput, error) {
	req := struct {
		UserType string `json:"userType"`
	}{
		UserType: userType,
	}
	var out SetCallerUserTypeOutput
	if err := c.DoJSON(ctx, http.MethodPut, "/admin/access/me/user-type", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutTeamGroundRules replaces a team's ground rules via PUT /admin/teams/{teamID}/ground-rules.
func (c *Client) PutTeamGroundRules(ctx context.Context, teamID string, rules []models.ModelsGroundRule) ([]models.ModelsGroundRule, error) {
	if rules == nil {
		rules = []models.ModelsGroundRule{}
	}
	req := struct {
		GroundRules []models.ModelsGroundRule `json:"groundRules"`
	}{
		GroundRules: rules,
	}
	var out struct {
		GroundRules []models.ModelsGroundRule `json:"groundRules"`
	}
	path := "/admin/teams/" + url.PathEscape(teamID) + "/ground-rules"
	if err := c.DoJSON(ctx, http.MethodPut, path, nil, req, &out); err != nil {
		return nil, err
	}
	return out.GroundRules, nil
}
