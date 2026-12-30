package mcp

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/findings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func registerUnifiedTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerSearchTool(s, c, d)
	registerFindingEventsTool(s, c)
	for _, verb := range findings.Verbs {
		if !verb.Write {
			registerVerbTool(s, c, verb)
		}
	}
	registerFeedbackReadTool(s, c)
}

// registerFindingWriteTools adds every tool that changes a finding, its ticket
// or its feedback, or that starts a fix. No read-only tool set has them.
func registerFindingWriteTools(s *server.MCPServer, c *api.Client) {
	for _, verb := range findings.Verbs {
		if verb.Write {
			registerVerbTool(s, c, verb)
		}
	}
	registerFeedbackWriteTool(s, c)
	registerFixTool(s, c)
}

// findingsSearchScope tells a caller which findings the unified search lists.
const findingsSearchScope = "The search also lists findings whose triage has not finished or has failed. Such a finding has the severity that the scanner reported."

// repositoryFilterHelp describes how the unified search matches a repository.
const repositoryFilterHelp = "Repository, owner/name preferred. It must match the stored name exactly, so a wrong name returns nothing. A bare name misses pentest findings that hold the full name. Cloud and bug hunt findings have no repository, so this filter excludes them."

// repositoryDefaultHelp describes the default of the search's repository filter.
const repositoryDefaultHelp = " When it is omitted, a server started with --repo or inside a git repository searches that repository, except for cloud and bug hunt findings. Pass " + allRepositories + " to search every repository."

func registerSearchTool(s *server.MCPServer, c *api.Client, d Defaults) {
	s.AddTool(
		readOnlyTool(
			"nullify_search_findings",
			mcp.WithDescription("Search security findings across all or a specific scanner type. Returns one page of compact rows (id, type, priority, severity, title, location, repository); call nullify_get_finding for the full record of a finding. "+
				"The result reports total, returned and truncated, so that an empty result can be told apart from a cut-off one, and next_cursor when more rows exist. An access failure is an error, never an empty result. "+findingsSearchScope),
			mcp.WithString("type", mcp.Description("Finding type to search"), mcp.Enum(findings.AcceptedNames(func(findings.Type) bool { return true })...)),
			mcp.WithString("severity", mcp.Description("Filter by severity"), mcp.Enum("critical", "high", "medium", "low")),
			mcp.WithString("priority", mcp.Description("Filter by priority, the ranking that the triage of a finding sets"), mcp.Enum(findings.Priorities...)),
			mcp.WithString("status", mcp.Description("Filter by status"), mcp.Enum(findings.Statuses...)),
			mcp.WithString("repository", mcp.Description(repositoryFilterHelp+repositoryDefaultHelp)),
			mcp.WithString("from", mcp.Description("Only findings at or after this RFC 3339 time, such as 2026-11-01T00:00:00Z. Any other format is an error.")),
			mcp.WithString("to", mcp.Description("Only findings at or before this RFC 3339 time, such as 2026-11-01T00:00:00Z. Any other format is an error.")),
			mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("Rows per page (default %d, at most %d)", defaultPageSize, maxPageSize))),
			mcp.WithString("cursor", mcp.Description("The next_cursor of an earlier result, to read the next page. Keep the other arguments the same.")),
		),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request.GetArguments()
			var apiTypes []string
			if name := getStringArg(args, "type"); name != "" {
				types, err := findings.APITypesFor(name)
				if err != nil {
					return toolError(err), nil
				}
				apiTypes = types
			}
			at, err := decodeCursor(getStringArg(args, "cursor"), pageSize(args))
			if err != nil {
				return toolError(err), nil
			}
			if at.Scope != "" {
				return toolError(errInvalidCursor), nil
			}

			explicit := getStringArg(args, "repository")
			opts := findings.SearchOptions{
				APITypes:   apiTypes,
				Severity:   getStringArg(args, "severity"),
				Priority:   getStringArg(args, "priority"),
				Repository: d.searchRepository(explicit, apiTypes),
				Status:     getStringArg(args, "status"),
				From:       getStringArg(args, "from"),
				To:         getStringArg(args, "to"),
			}
			result, err := findings.SearchPage(ctx, c, opts, at.Page, at.Size)
			if err != nil {
				return toolError(err), nil
			}
			page, err := toPage(result, "", at.Page, at.Size)
			if err != nil {
				return toolError(err), nil
			}

			out, err := json.Marshal(page)
			if err != nil {
				return toolError(err), nil
			}
			return withNote(toolResult(string(out)), defaultRepositoryNote(explicit, opts.Repository)), nil
		},
	)
}

func registerFindingEventsTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool(
			"nullify_get_finding_events",
			mcp.WithDescription("Get the event history for a finding (status changes, triage, autofix activity)."),
			mcp.WithString("id", mcp.Required(), mcp.Description("Finding ID")),
			mcp.WithNumber("limit", mcp.Description("Max events (default 50)")),
		),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request.GetArguments()
			limit := getIntArg(args, "limit", 50)
			out, err := c.CreateAdminEvents(ctx, api.CreateAdminEventsInput{
				FindingIds: []string{getStringArg(args, "id")},
				Limit:      &limit,
			})
			if err != nil {
				return toolError(err), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return toolError(err), nil
			}
			return toolResult(string(b)), nil
		},
	)
}

func registerVerbTool(s *server.MCPServer, c *api.Client, verb findings.Verb) {
	options := []mcp.ToolOption{
		mcp.WithDescription(verb.Description),
		mcp.WithString("type", mcp.Required(), mcp.Description("Finding type. The type value of a search result is accepted as it is."), mcp.Enum(verb.TypeValues()...)),
		mcp.WithString("id", mcp.Required(), mcp.Description("Finding ID")),
	}
	if verb.NeedsAllowlistType {
		options = append(options, mcp.WithString("allowlist_type", mcp.Required(), mcp.Description("Why the finding is being allowlisted. Use UserFalsePositive when triage was wrong and UserAssumeRisk only when the risk is real and accepted. For a CSPM false positive use nullify_mark_false_positive, because this tool does not set is_false_positive on a CSPM finding."), mcp.Enum(findings.AllowlistTypes...)))
	}
	if verb.NeedsReason {
		options = append(options, mcp.WithString("reason", mcp.Required(), mcp.Description("Human-readable reason")))
	}

	newTool := readOnlyTool
	if verb.Write {
		newTool = writeTool
	}

	s.AddTool(
		newTool(verb.Tool, options...),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request.GetArguments()
			return wrapRaw(verb.Run(ctx, c, getStringArg(args, "type"), getStringArg(args, "id"), findings.Params{
				Reason:        getStringArg(args, "reason"),
				AllowlistType: getStringArg(args, "allowlist_type"),
			}))
		},
	)
}

func registerFeedbackWriteTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		writeTool(
			"nullify_submit_finding_feedback",
			mcp.WithDescription("Record feedback on a finding of any type. This never changes the finding."),
			mcp.WithString("id", mcp.Required(), mcp.Description("Finding ID")),
			mcp.WithString("verdict", mcp.Required(), mcp.Description("Feedback verdict"), mcp.Enum(findings.FeedbackVerdicts...)),
			mcp.WithString("comment", mcp.Description("Optional comment")),
		),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request.GetArguments()
			return wrapRaw(findings.SubmitFeedback(ctx, c, getStringArg(args, "id"), getStringArg(args, "verdict"), getStringArg(args, "comment")))
		},
	)
}

func registerFeedbackReadTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool(
			"nullify_get_finding_feedback",
			mcp.WithDescription("List the feedback recorded on a finding of any type."),
			mcp.WithString("id", mcp.Required(), mcp.Description("Finding ID")),
		),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return wrapRaw(findings.ListFeedback(ctx, c, getStringArg(request.GetArguments(), "id")))
		},
	)
}

func registerFixTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		writeTool(
			"nullify_fix_finding",
			mcp.WithDescription("Start an autofix run for a finding and return at once. A run can take up to 45 minutes and opens any pull request itself. Call nullify_get_fix_status to follow the run and nullify_get_fix_diff to read its change."),
			mcp.WithString("type", mcp.Required(), mcp.Description("Finding type"), mcp.Enum(findings.AcceptedNames(func(t findings.Type) bool { return t.AutofixFix != nil })...)),
			mcp.WithString("id", mcp.Required(), mcp.Description("Finding ID")),
		),
		func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request.GetArguments()
			start, err := findings.StartFix(ctx, c, getStringArg(args, "type"), getStringArg(args, "id"))
			if err != nil {
				return toolError(err), nil
			}

			out, err := json.Marshal(map[string]string{"state": start.State, "run_id": start.RunID, "check_with": "nullify_get_fix_status"})
			if err != nil {
				return toolError(err), nil
			}
			return toolResult(string(out)), nil
		},
	)
}

// defaultRepositoryNote returns the note for a search that the default
// repository filtered, and "" when the caller chose the filter or none applied.
func defaultRepositoryNote(explicit, applied string) string {
	if explicit != "" || applied == "" {
		return ""
	}
	return repositoryNote(applied)
}

// wrapRaw converts an API response into an MCP tool result.
func wrapRaw(data json.RawMessage, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return toolError(err), nil
	}
	return toolResult(string(data)), nil
}

// marshalOut turns a typed generated-client result into JSON.
func marshalOut[T any](out *T, err error) (json.RawMessage, error) {
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}
