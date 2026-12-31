package mcp

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/logger"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// ServeWithClient runs the MCP server over stdio, driving the generated
// api.Client. Each call's org comes from orgs and travels in the request
// context, so apiClient's HTTP client must route through ScopeTransport.
// defaults, such as the repository of --repo, apply to calls that do not set
// them.
func ServeWithClient(ctx context.Context, apiClient *api.Client, toolSet ToolSet, orgs Orgs, defaults Defaults) error {
	return serveWithClientIO(ctx, apiClient, toolSet, orgs, defaults, os.Stdin, os.Stdout)
}

func serveWithClientIO(ctx context.Context, apiClient *api.Client, toolSet ToolSet, orgs Orgs, defaults Defaults, stdin io.Reader, stdout io.Writer) error {
	s := NewServer(apiClient, toolSet, orgs, defaults)

	logger.L(ctx).Debug("starting MCP server over stdio", logger.String("toolSet", string(toolSet)))

	stdioServer := server.NewStdioServer(s)
	return stdioServer.Listen(ctx, stdin, stdout)
}

// NewServer builds the MCP server: the tool set, list_organizations, an
// optional org argument on every other tool, and the resources and prompts.
// A selfhosted tool set gets the server of NewSelfhostedServer, without a
// runner.
func NewServer(apiClient *api.Client, toolSet ToolSet, orgs Orgs, defaults Defaults) *server.MCPServer {
	if IsSelfhostedToolSet(toolSet) {
		return NewSelfhostedServer(toolSet, nil)
	}
	s := server.NewMCPServer(
		"Nullify",
		logger.Version,
		server.WithToolCapabilities(true),
		// The server never sends resource updates, so it does not offer
		// subscriptions.
		server.WithResourceCapabilities(false, false),
		server.WithPromptCapabilities(true),
		server.WithToolHandlerMiddleware(orgMiddleware(orgs)),
		server.WithResourceHandlerMiddleware(resourceOrgMiddleware(orgs)),
	)

	registerTools(s, apiClient, toolSet, defaults)
	addOrgArgument(s)
	registerOrgTools(s, orgs)
	registerResources(s, apiClient, defaults)
	registerPrompts(s)
	server.WithInstructions(instructions(s))(s)
	return s
}

// NewGatewayServer builds a tenant-scoped MCP server for direct AI Gateway sessions
// exposing the requested persona toolset without cross-tenant organization switching.
func NewGatewayServer(apiClient *api.Client, toolSet ToolSet, defaults Defaults) *server.MCPServer {
	s := server.NewMCPServer(
		"Nullify",
		logger.Version,
		server.WithToolCapabilities(false),
		server.WithToolHandlerMiddleware(func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
			return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if hasScopeOverrideArg(req.GetArguments()) {
					return toolError(fmt.Errorf("scope overrides are not allowed")), nil
				}
				return next(ctx, req)
			}
		}),
	)
	registerTools(s, apiClient, toolSet, defaults)
	server.WithInstructions(instructions(s))(s)
	return s
}

// registerTools selects which tools to expose. The default set is lean and
// read-only (write code safely, then the core find, investigate, scan and
// threat workflow) to keep the tool set small enough for reliable LLM
// selection. Every tool that changes state is in an opt-in set:
// findings-write, default-write or all.
func registerTools(s *server.MCPServer, c *api.Client, toolSet ToolSet, d Defaults) {
	switch toolSet {
	case ToolSetMinimal:
		registerCompositeTools(s, c, d)

	case ToolSetFindings:
		registerUnifiedTools(s, c, d)
		registerCompositeTools(s, c, d)

	case ToolSetFindingsWrite:
		registerUnifiedTools(s, c, d)
		registerFindingWriteTools(s, c)
		registerCompositeTools(s, c, d)

	case ToolSetAdmin:
		registerAdminTools(s, c, d)
		registerContextTools(s, c)
		registerRepositoryInsights(s, c, d)
		registerManagerTools(s, c)
		registerCompositeTools(s, c, d)

	case ToolSetDev:
		registerDevTools(s, c, d)

	case ToolSetSec:
		registerSecTools(s, c, d)

	case ToolSetDefaultWrite:
		registerDefaultTools(s, c, d)
		registerFindingWriteTools(s, c)
		registerScanWriteTools(s, c)
		registerThreatWriteTools(s, c)
		registerMemoryWriteTools(s, c, d)
		registerRequestPackageExceptionTool(s, c)
		registerReplacedTool(s, "nullify_create_sandbox", "nullify agent start")

	case ToolSetAll:
		registerSecTools(s, c, d)
		registerFindingWriteTools(s, c)
		registerScanWriteTools(s, c)
		registerThreatWriteTools(s, c)
		registerPentestWriteTools(s, c)
		registerMemoryWriteTools(s, c, d)
		registerRequestPackageExceptionTool(s, c)
		registerReplacedTool(s, "nullify_create_sandbox", "nullify agent start")

	default:
		registerDefaultTools(s, c, d)
	}
}

// registerDefaultTools adds the read-only tools of the default set. Of the
// ownership, memory and ways of working tools it has only
// nullify_get_file_context, which answers from all of them in one call.
func registerDefaultTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerCodingTools(s, c, d)
	registerUnifiedTools(s, c, d)
	registerCompositeTools(s, c, d)
	registerContextTools(s, c)
	registerRepositoryInsights(s, c, d)
	registerScanTools(s, c)
	registerThreatTools(s, c)
}

// registerCodingTools adds the read-only tools that a coding agent calls while
// it writes code: before it edits a file, before it adds a package and before it
// finishes.
func registerCodingTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerFileContextTool(s, c, d)
	registerLocalSecurityTools(s, c, d)
}

func registerDevTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerRepositoryContextTool(s, c, d)
	registerRepositoryLookupTools(s, c)
	registerVaultAndRecipeTools(s, c, d)
	registerKnowledgeSearchTool(s, c)
	registerMemoryReadTools(s, c, d)
	registerGroundRulesTool(s, c)
	registerAppAndDeploymentTools(s, c, d)
	registerOrgContextTools(s, c, d)
	registerObservabilityTools(s, c)
	registerRepoFindingsTool(s, c, d)
	registerUnifiedTools(s, c, d)
	registerCodingTools(s, c, d)
	registerReplacedTool(s, "nullify_list_sandboxes", "nullify agent list --json")
	registerReplacedTool(s, "nullify_get_sandbox_diff", "nullify agent diff")
}

func registerSecTools(s *server.MCPServer, c *api.Client, d Defaults) {
	registerDefaultTools(s, c, d)
	registerManagerTools(s, c)
	registerGroundRulesTool(s, c)
	registerAdminTools(s, c, d)
	registerCSPMTools(s, c)
	registerCloudReconTools(s, c)
	registerAppAndDeploymentTools(s, c, d)
	registerPentestReadTools(s, c)
	registerObservabilityTools(s, c)
	registerSecurityPlatformTools(s, c)
	registerExternalScannerTools(s, c)
	registerMemoryReadTools(s, c, d)
	registerOrgContextTools(s, c, d)
	registerAssetGraphTools(s, c)
	registerVaultAndRecipeTools(s, c, d)
	registerKnowledgeSearchTool(s, c)
	registerReplacedTool(s, "nullify_list_sandboxes", "nullify agent list --json")
	registerReplacedTool(s, "nullify_get_sandbox_diff", "nullify agent diff")
}

// registerReplacedTool adds a tool that does nothing and names the command that replaced it.
func registerReplacedTool(s *server.MCPServer, name, command string) {
	s.AddTool(
		readOnlyTool(name, mcp.WithDescription(fmt.Sprintf("Does nothing now. Run the command '%s' instead.", command))),
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return toolError(fmt.Errorf("%s does nothing now; run the command '%s' instead", name, command)), nil
		},
	)
}

// readOnlyTool builds a tool that changes nothing on the server, so a client can
// repeat a call.
func readOnlyTool(name string, options ...mcp.ToolOption) mcp.Tool {
	return mcp.NewTool(name, append(options, mcp.WithReadOnlyHintAnnotation(true), mcp.WithDestructiveHintAnnotation(false), mcp.WithIdempotentHintAnnotation(true))...)
}

// writeTool builds a tool that changes state on the server. The destructive hint
// tells the client to ask a person before it calls the tool.
func writeTool(name string, options ...mcp.ToolOption) mcp.Tool {
	return mcp.NewTool(name, append(options, mcp.WithReadOnlyHintAnnotation(false), mcp.WithDestructiveHintAnnotation(true))...)
}

func getStringArg(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

func getIntArg(args map[string]any, key string, defaultVal int) int {
	v, ok := args[key]
	if !ok {
		return defaultVal
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return defaultVal
	}
}

func getFloatArg(args map[string]any, key string) float64 {
	switch n := args[key].(type) {
	case float64:
		return n
	case int:
		return float64(n)
	default:
		return 0
	}
}
