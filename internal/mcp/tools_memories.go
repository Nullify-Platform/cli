package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

var (
	memoryClasses = []string{"episodic", "procedural", "prospective", "retrieval", "semantic"}
	memoryScopes  = []string{"ORGANIZATION", "REPOSITORY", "CLOUD", "TEAM", "PERSONAL"}
	memoryTypes   = []string{
		"KNOWLEDGE", "ANALYSIS", "AUTOFIX", "BRANCH_NAMING_CONVENTION",
		"DISCOVERY", "ESCALATION", "FOLLOW_UP", "HISTORICAL",
		"REMEDIATION", "TRIAGE", "VALIDATION", "OTHER",
	}
	memoryPriorities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
)

func registerRecallMemoriesTool(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool("nullify_recall_memories",
			mcp.WithDescription("Recall cognitive memories scoped by repository, file path, finding ID, anchors, memory class, or minimum trust tier."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Search query describing the fact or context to recall")),
			mcp.WithString("repository", mcp.Description("Repository owner/name to scope recall (optional)")),
			mcp.WithString("file_path", mcp.Description("File path anchor to scope recall (optional)")),
			mcp.WithString("finding_id", mcp.Description("Finding ID anchor to scope recall (optional)")),
			mcp.WithString("anchors", mcp.Description("Comma-separated anchor strings (optional)")),
			mcp.WithString("memory_class", mcp.Description("Filter by cognitive memory class"), mcp.Enum(memoryClasses...)),
			mcp.WithNumber("min_trust_tier", mcp.Description("Minimum trust tier filter")),
			mcp.WithString("scope", mcp.Description("Memory scope filter"), mcp.Enum(memoryScopes...)),
			mcp.WithBoolean("include_org_wide", mcp.Description("Include organization-wide memories alongside scoped results")),
			mcp.WithNumber("limit", mcp.Description("Max memories to return (default 10)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			query := strings.TrimSpace(getStringArg(args, "query"))
			if query == "" {
				return toolError(errors.New("query is required")), nil
			}
			if err := checkSecretInput("query", query); err != nil {
				return toolError(err), nil
			}

			anchors := buildMemoryAnchors(ctx, c, args, d, true)
			limit := getIntArg(args, "limit", 10)
			in := api.CreateContextMemoriesSearchInput{
				Query:   query,
				Anchors: anchors,
				Limit:   optionalPositive(limit),
			}
			if mc := strings.TrimSpace(getStringArg(args, "memory_class")); mc != "" {
				val := models.ModelsMemoryMemoryClass(mc)
				in.MemoryClass = &val
			}
			if sc := strings.TrimSpace(getStringArg(args, "scope")); sc != "" {
				val := models.ModelsMemoryScope(sc)
				in.Scope = &val
			}
			if tier := getIntArg(args, "min_trust_tier", 0); tier > 0 {
				in.MinTrustTier = &tier
			}
			if inc, ok := getBoolArg(args, "include_org_wide"); ok {
				in.IncludeOrgWide = &inc
			}
			return redactToolResult(wrapTyped(c.CreateContextMemoriesSearch(ctx, in)))
		},
	)
}

func registerMemoryReadTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerRecallMemoriesTool(s, c, d)

	s.AddTool(
		readOnlyTool("nullify_grep_memories",
			mcp.WithDescription("Search cognitive memories by exact or regular-expression text pattern."),
			mcp.WithString("pattern", mcp.Required(), mcp.Description("Pattern to match in stored memories")),
			mcp.WithString("memory_class", mcp.Description("Filter by cognitive memory class"), mcp.Enum(memoryClasses...)),
			mcp.WithNumber("min_trust_tier", mcp.Description("Minimum trust tier filter")),
			mcp.WithString("scope", mcp.Description("Memory scope filter"), mcp.Enum(memoryScopes...)),
			mcp.WithNumber("limit", mcp.Description("Max memories to return (default 20)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			pattern := strings.TrimSpace(getStringArg(args, "pattern"))
			if pattern == "" {
				return toolError(errors.New("pattern is required")), nil
			}
			if err := checkSecretInput("pattern", pattern); err != nil {
				return toolError(err), nil
			}

			in := api.CreateContextMemoriesGrepInput{
				Pattern: pattern,
				Limit:   optionalPositive(getIntArg(args, "limit", 20)),
			}
			if mc := strings.TrimSpace(getStringArg(args, "memory_class")); mc != "" {
				val := models.ModelsMemoryMemoryClass(mc)
				in.MemoryClass = &val
			}
			if sc := strings.TrimSpace(getStringArg(args, "scope")); sc != "" {
				val := models.ModelsMemoryScope(sc)
				in.Scope = &val
			}
			if tier := getIntArg(args, "min_trust_tier", 0); tier > 0 {
				in.MinTrustTier = &tier
			}
			return redactToolResult(wrapTyped(c.CreateContextMemoriesGrep(ctx, in)))
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_ways_of_working",
			mcp.WithDescription("Get company and team ways-of-working ground rules, engineering standards, and standing procedural memories."),
			mcp.WithString("team", mcp.Description("Optional team name or ID to include team-specific rules")),
			mcp.WithString("repository", mcp.Description("Optional repository owner/name to include repository-specific rules")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			repo := getStringArg(args, "repository")
			if repo == "" {
				repo = d.Repository
			}
			out, err := getWaysOfWorking(ctx, c, getStringArg(args, "team"), repo)
			if err != nil {
				return toolError(err), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return toolError(err), nil
			}
			return redactToolResult(toolResult(string(b)), nil)
		},
	)
}

func registerMemoryWriteTools(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		writeTool("nullify_save_memory",
			mcp.WithDescription("Save a new scoped cognitive memory for the organization or repository."),
			mcp.WithString("content", mcp.Required(), mcp.Description("Fact, convention, or architectural decision to store")),
			mcp.WithString("title", mcp.Description("Short title for the memory")),
			mcp.WithString("memory_type", mcp.Description("Memory type (default KNOWLEDGE)"), mcp.Enum(memoryTypes...)),
			mcp.WithString("memory_class", mcp.Description("Cognitive memory class"), mcp.Enum(memoryClasses...)),
			mcp.WithString("scope", mcp.Description("Memory scope"), mcp.Enum(memoryScopes...)),
			mcp.WithString("repository", mcp.Description("Repository owner/name anchor (optional)")),
			mcp.WithString("file_path", mcp.Description("File path anchor (optional)")),
			mcp.WithString("anchors", mcp.Description("Comma-separated additional anchors")),
			mcp.WithString("tags", mcp.Description("Comma-separated tags")),
			mcp.WithString("priority", mcp.Description("Memory priority"), mcp.Enum(memoryPriorities...)),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			content := strings.TrimSpace(getStringArg(args, "content"))
			if content == "" {
				return toolError(errors.New("content is required")), nil
			}
			if err := checkSecretInput("content", content); err != nil {
				return toolError(err), nil
			}
			title := strings.TrimSpace(getStringArg(args, "title"))
			if err := checkSecretInput("title", title); err != nil {
				return toolError(err), nil
			}

			memType := models.ModelsMemoryMemoryTypeKnowledge
			if t := strings.TrimSpace(getStringArg(args, "memory_type")); t != "" {
				memType = models.ModelsMemoryMemoryType(t)
			}

			in := api.CreateContextMemoriesInput{
				Content:       content,
				MemoryType:    memType,
				IsUserCreated: boolPtr(true),
				Anchors:       buildMemoryAnchors(ctx, c, args, d, false),
				Tags:          splitCSV(getStringArg(args, "tags")),
			}
			if title != "" {
				in.Title = &title
			}
			if mc := strings.TrimSpace(getStringArg(args, "memory_class")); mc != "" {
				val := models.ModelsMemoryMemoryClass(mc)
				in.MemoryClass = &val
			}
			if sc := strings.TrimSpace(getStringArg(args, "scope")); sc != "" {
				val := models.ModelsMemoryScope(sc)
				in.Scope = &val
			}
			if pr := strings.TrimSpace(getStringArg(args, "priority")); pr != "" {
				val := models.ModelsMemoryPriority(pr)
				in.Priority = &val
			}
			return redactToolResult(wrapTyped(c.CreateContextMemories(ctx, in)))
		},
	)

	s.AddTool(
		writeTool("nullify_retract_memory",
			mcp.WithDescription("Retract an outdated or incorrect cognitive memory with a reason."),
			mcp.WithString("memory_id", mcp.Required(), mcp.Description("ID of the memory to retract")),
			mcp.WithString("reason", mcp.Required(), mcp.Description("Reason for retracting the memory")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			id := strings.TrimSpace(getStringArg(args, "memory_id"))
			reason := strings.TrimSpace(getStringArg(args, "reason"))
			if id == "" || reason == "" {
				return toolError(errors.New("memory_id and reason are required")), nil
			}
			if err := checkSecretInput("reason", reason); err != nil {
				return toolError(err), nil
			}
			return redactToolResult(wrapTyped(c.CreateContextMemoriesMemoryIdRetract(ctx, api.CreateContextMemoriesMemoryIdRetractInput{
				MemoryID: id,
				Reason:   reason,
			})))
		},
	)
}

func resolveRepoMemoryAnchors(ctx context.Context, c *api.Client, repo string, includeLegacyName bool) []string {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil
	}
	var anchors []string
	if c != nil && strings.Contains(repo, "/") {
		if id, err := resolveRepositoryID(ctx, c, "", repo); err == nil && id != "" && id != repo {
			anchors = append(anchors, "repo:"+id)
			if includeLegacyName {
				anchors = append(anchors, "repo:"+repo)
			}
			return anchors
		}
	}
	return []string{"repo:" + repo}
}

func buildMemoryAnchors(ctx context.Context, c *api.Client, args map[string]any, d Defaults, isQuery bool) []string {
	var anchors []string
	repo := strings.TrimSpace(getStringArg(args, "repository"))
	if repo == "" && getStringArg(args, "scope") == string(models.ModelsMemoryScopeRepository) {
		repo = d.Repository
	}
	if repo != "" {
		anchors = append(anchors, resolveRepoMemoryAnchors(ctx, c, repo, isQuery)...)
	}
	if fp := strings.TrimSpace(getStringArg(args, "file_path")); fp != "" {
		anchors = append(anchors, "file:"+fp)
	}
	if fid := strings.TrimSpace(getStringArg(args, "finding_id")); fid != "" {
		anchors = append(anchors, "finding:"+fid)
	}
	anchors = append(anchors, splitCSV(getStringArg(args, "anchors"))...)
	return anchors
}

type waysOfWorkingResult struct {
	Team          string                                 `json:"team,omitempty"`
	Repository    string                                 `json:"repository,omitempty"`
	Organization  *models.EndpointsGetOrganizationOutput `json:"organization,omitempty"`
	GroundRules   *models.ModelsManagerGroundRules       `json:"groundRules,omitempty"`
	StandingRules []models.ModelsMemory                  `json:"standingRules"`
	Errors        []string                               `json:"errors,omitempty"`
}

func getWaysOfWorking(ctx context.Context, c *api.Client, team, repo string) (waysOfWorkingResult, error) {
	result := waysOfWorkingResult{
		Team:          strings.TrimSpace(team),
		Repository:    strings.TrimSpace(repo),
		StandingRules: []models.ModelsMemory{},
	}

	var anchors []string
	if result.Team != "" {
		anchors = append(anchors, "team:"+result.Team)
	}
	if result.Repository != "" {
		anchors = append(anchors, resolveRepoMemoryAnchors(ctx, c, result.Repository, true)...)
	}

	orgOut, orgErr := c.ListContextOrganization(ctx, api.ListContextOrganizationInput{})
	if orgErr != nil {
		result.Errors = append(result.Errors, "organization context: "+orgErr.Error())
	} else {
		result.Organization = orgOut
	}

	grOut, grErr := c.ListManagerGroundrules(ctx, api.ListManagerGroundrulesInput{})
	if grErr == nil && grOut != nil && grOut.GroundRules != nil {
		result.GroundRules = grOut.GroundRules
	}

	procedural := models.ModelsMemoryMemoryClassProcedural
	searchOut, memErr := c.CreateContextMemoriesSearch(ctx, api.CreateContextMemoriesSearchInput{
		Query:          "ways of working engineering ground rules conventions standards",
		MemoryClass:    &procedural,
		Anchors:        anchors,
		IncludeOrgWide: boolPtr(true),
		Limit:          limitPtr(20),
	})
	if memErr != nil {
		result.Errors = append(result.Errors, "standing rules: "+memErr.Error())
	} else if searchOut != nil {
		for _, item := range searchOut.Results {
			result.StandingRules = append(result.StandingRules, item.Memory)
		}
	}

	if orgErr != nil && memErr != nil && grErr != nil {
		return result, memErr
	}
	return result, nil
}
