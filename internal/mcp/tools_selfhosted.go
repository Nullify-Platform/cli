package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/selfhostedtools"
)

const (
	selfhostedPlanTool  = "selfhosted_plan"
	selfhostedApplyTool = "selfhosted_apply"
)

// errNoSelfhostedRunner is returned by a selfhosted tool of a server that was
// built without a runner, such as the server that lists the tool surface.
var errNoSelfhostedRunner = errors.New("selfhosted tools are not available in this server")

// IsSelfhostedToolSet reports whether the tool set operates a self-hosted
// installation. These tool sets need a kubeconfig, not a Nullify login.
func IsSelfhostedToolSet(set ToolSet) bool {
	return set == ToolSetSelfhosted || set == ToolSetSelfhostedWrite
}

// ServeSelfhosted runs the MCP server of a selfhosted tool set over stdio.
func ServeSelfhosted(ctx context.Context, toolSet ToolSet, runner *selfhostedtools.Runner) error {
	return serveSelfhostedIO(ctx, toolSet, runner, os.Stdin, os.Stdout)
}

func serveSelfhostedIO(ctx context.Context, toolSet ToolSet, runner *selfhostedtools.Runner, stdin io.Reader, stdout io.Writer) error {
	logger.L(ctx).Debug("starting selfhosted MCP server over stdio", logger.String("toolSet", string(toolSet)))
	return server.NewStdioServer(NewSelfhostedServer(toolSet, runner)).Listen(ctx, stdin, stdout)
}

// NewSelfhostedServer builds the MCP server of a selfhosted tool set. It has
// no organization argument, resources or prompts: the tools act on the
// cluster of the kubeconfig. A nil runner gives tools that return an error.
func NewSelfhostedServer(toolSet ToolSet, runner *selfhostedtools.Runner) *server.MCPServer {
	s := server.NewMCPServer("Nullify self-hosted", logger.Version, server.WithToolCapabilities(true))
	registerSelfhostedTools(s, runner)
	if toolSet == ToolSetSelfhostedWrite {
		registerSelfhostedWriteTools(s, runner)
	}
	return s
}

// registerSelfhostedTools adds one read-only tool for each read action.
func registerSelfhostedTools(s *server.MCPServer, runner *selfhostedtools.Runner) {
	for _, a := range selfhostedtools.Actions() {
		if a.Write {
			continue
		}
		tool := readOnlyTool("selfhosted_"+a.Name, mcp.WithDescription(a.Description+" Reads the self-hosted Nullify installation; changes nothing."))
		setParams(&tool, a.AllParams())
		s.AddTool(tool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if runner == nil {
				return toolError(errNoSelfhostedRunner), nil
			}
			return selfhostedResult(runner.Read(ctx, a.Name, req.GetArguments()))
		})
	}
}

// registerSelfhostedWriteTools adds the two steps of a change: a plan, which
// shows the dry run, and the apply of that plan.
func registerSelfhostedWriteTools(s *server.MCPServer, runner *selfhostedtools.Runner) {
	writes := selfhostedtools.Names(true)
	s.AddTool(readOnlyTool(selfhostedPlanTool,
		mcp.WithDescription("Plan a change to the self-hosted Nullify installation. Runs the dry run of the action and "+
			"returns a plan_id and a preview of what would change. Nothing changes. Show the preview to the user, "+
			"then call selfhosted_apply with the plan_id only if the user agrees. A plan expires after 10 minutes."),
		mcp.WithString("action", mcp.Required(), mcp.Enum(writes...), mcp.Description("The change to plan.")),
		mcp.WithObject("args", mcp.Description(selfhostedtools.ArgsHelp(writes)))),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if runner == nil {
				return toolError(errNoSelfhostedRunner), nil
			}
			args, err := objectArg(req.GetArguments(), "args")
			if err != nil {
				return toolError(err), nil
			}
			return selfhostedResult(runner.Plan(ctx, getStringArg(req.GetArguments(), "action"), args))
		})

	s.AddTool(writeTool(selfhostedApplyTool,
		mcp.WithDescription("Apply a plan from selfhosted_plan to the self-hosted Nullify installation. Call it only "+
			"after the user agreed to the preview. It refuses a plan that is unknown, expired or already applied, and "+
			"a plan made before the installation changed; then make a new plan."),
		mcp.WithString("plan_id", mcp.Required(), mcp.Description("The plan_id that selfhosted_plan returned.")),
		mcp.WithBoolean("confirm", mcp.Required(), mcp.Description("Must be true: the user agreed to the preview."))),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if runner == nil {
				return toolError(errNoSelfhostedRunner), nil
			}
			confirm, _ := req.GetArguments()["confirm"].(bool)
			return selfhostedResult(runner.Apply(ctx, getStringArg(req.GetArguments(), "plan_id"), confirm))
		})
}

// setParams sets the input schema of the tool to the parameters.
func setParams(tool *mcp.Tool, params []selfhostedtools.Param) {
	props := map[string]any{}
	var required []string
	for _, p := range params {
		props[p.Name] = p.Property()
		if p.Required {
			required = append(required, p.Name)
		}
	}
	tool.InputSchema.Properties = props
	tool.InputSchema.Required = required
}

func objectArg(args map[string]any, key string) (selfhostedtools.Args, error) {
	switch v := args[key].(type) {
	case nil:
		return nil, nil
	case map[string]any:
		return v, nil
	default:
		return nil, errors.New(key + " must be an object")
	}
}

func selfhostedResult[T any](v T, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		return toolError(err), nil
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return toolError(err), nil
	}
	return toolResult(string(data)), nil
}
