package mcp

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/seccmd"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func registerResources(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://posture",
			Name:        "Security Posture",
			Description: "Current security posture summary across all finding types",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, request mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			out, err := c.CreateAdminMetricsOverview(ctx, metricsOverviewInput(d.metricsRepository()))
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(out)
			if err != nil {
				return nil, err
			}
			return []mcplib.ResourceContents{
				mcplib.TextResourceContents{URI: "nullify://posture", MIMEType: "application/json", Text: string(data)},
			}, nil
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://repos",
			Name:        "Monitored Repositories",
			Description: "List of repositories monitored by Nullify",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, request mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			out, err := c.ListContextRepositories(ctx, api.ListContextRepositoriesInput{})
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(out)
			if err != nil {
				return nil, err
			}
			return []mcplib.ResourceContents{
				mcplib.TextResourceContents{URI: "nullify://repos", MIMEType: "application/json", Text: string(data)},
			}, nil
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://recent-findings",
			Name:        "Recent Findings",
			Description: "The " + strconv.Itoa(recentFindingsCount) + " newest findings of SAST, SCA dependencies and secret credentials, newest first, across every repository",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, request mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			type entry struct {
				Type  string          `json:"type"`
				Error string          `json:"error,omitempty"`
				Data  json.RawMessage `json:"data,omitempty"`
			}
			var out []entry
			for _, r := range recentListers {
				data, err := r.list(ctx, c)
				if err != nil {
					out = append(out, entry{Type: r.name, Error: err.Error()})
					continue
				}
				out = append(out, entry{Type: r.name, Data: data})
			}
			b, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return nil, err
			}
			return []mcplib.ResourceContents{
				mcplib.TextResourceContents{URI: "nullify://recent-findings", MIMEType: "application/json", Text: string(b)},
			}, nil
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://repo-context",
			Name:        "Current Repository Context",
			Description: "Stored summary, projects, languages, and linked cloud accounts for the server's default repository",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, _ mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			if d.Repository == "" {
				return jsonResource("nullify://repo-context", map[string]string{
					"status": "no default repository configured",
				})
			}
			v, err := seccmd.RepositoryContext(ctx, c, d.Repository)
			if err != nil {
				return nil, err
			}
			return []mcplib.ResourceContents{
				mcplib.TextResourceContents{URI: "nullify://repo-context", MIMEType: "application/json", Text: string(v.Data)},
			}, nil
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://standing-rules",
			Name:        "Standing Rules and Ways of Working",
			Description: "Company and team ground rules and standing procedural cognitive memories",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, _ mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			out, err := getWaysOfWorking(ctx, c, "", d.Repository)
			if err != nil {
				return nil, err
			}
			return jsonResource("nullify://standing-rules", out)
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://org-context",
			Name:        "Organization Context",
			Description: "Organization profile, architecture context, and administrative details",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, _ mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			out := map[string]any{}
			ctxOrg, ctxErr := c.ListContextOrganization(ctx, api.ListContextOrganizationInput{})
			if ctxErr == nil {
				out["context"] = ctxOrg
			}
			adminOrg, adminErr := c.ListAdminOrganization(ctx, api.ListAdminOrganizationInput{})
			if adminErr == nil {
				out["organization"] = adminOrg
			}
			if ctxErr != nil && adminErr != nil {
				return nil, ctxErr
			}
			return jsonResource("nullify://org-context", out)
		},
	)

	s.AddResource(
		mcplib.Resource{
			URI:         "nullify://ownership/current",
			Name:        "Current Repository Ownership",
			Description: "Owning team, CODEOWNERS, lead, Slack channel, ticket project, and suggested reviewers for the default repository",
			MIMEType:    "application/json",
		},
		func(ctx context.Context, _ mcplib.ReadResourceRequest) ([]mcplib.ResourceContents, error) {
			if d.Repository == "" {
				return jsonResource("nullify://ownership/current", map[string]string{
					"status": "no default repository configured",
				})
			}
			data, err := fetchCodeOwnership(ctx, c, d, "", d.Repository, "")
			if err != nil {
				return nil, err
			}
			return []mcplib.ResourceContents{
				mcplib.TextResourceContents{URI: "nullify://ownership/current", MIMEType: "application/json", Text: string(data)},
			}, nil
		},
	)
}

func jsonResource(uri string, v any) ([]mcplib.ResourceContents, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return []mcplib.ResourceContents{
		mcplib.TextResourceContents{URI: uri, MIMEType: "application/json", Text: string(b)},
	}, nil
}

// recentFindingsCount is how many findings of each type the recent-findings
// resource returns.
const recentFindingsCount = 5

// recentListers list the newest findings of each type in the recent-findings
// resource. The scanner list routes order by priority unless sortBy is time.
var recentListers = []struct {
	name string
	list func(ctx context.Context, c *api.Client) (json.RawMessage, error)
}{
	{"sast", func(ctx context.Context, c *api.Client) (json.RawMessage, error) {
		return marshalOut(c.ListSastFindings(ctx, api.ListSastFindingsInput{
			Limit: limitPtr(recentFindingsCount), SortBy: optionalString("time"), Sort: optionalString("desc"),
		}))
	}},
	{"sca_dependencies", func(ctx context.Context, c *api.Client) (json.RawMessage, error) {
		return marshalOut(c.ListScaDependenciesFindings(ctx, api.ListScaDependenciesFindingsInput{
			Limit: limitPtr(recentFindingsCount), SortBy: optionalString("time"), Sort: optionalString("desc"),
		}))
	}},
	{"secrets", func(ctx context.Context, c *api.Client) (json.RawMessage, error) {
		return marshalOut(c.ListSecretsCredentialsFindings(ctx, api.ListSecretsCredentialsFindingsInput{
			Limit: limitPtr(recentFindingsCount), SortBy: optionalString("time"), Sort: optionalString("desc"),
		}))
	}},
}
