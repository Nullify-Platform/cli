package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/server"
)

// PlatformTool describes one Nullify platform tool available to the gateway agent loop.
type PlatformTool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	ReadOnly    bool
	Destructive bool
}

// PlatformToolExecutor lists and executes Nullify platform tools directly in-process.
type PlatformToolExecutor interface {
	Tools() []PlatformTool
	Execute(ctx context.Context, name string, input json.RawMessage) (string, error)
}

// MCPPlatformExecutor adapts an in-process *server.MCPServer to PlatformToolExecutor
// without opening sockets or HTTP connections.
type MCPPlatformExecutor struct {
	srv   *server.MCPServer
	tools []PlatformTool
}

// NewMCPPlatformExecutor discovers all tools registered on srv and wraps srv for in-process execution.
func NewMCPPlatformExecutor(ctx context.Context, srv *server.MCPServer) (*MCPPlatformExecutor, error) {
	if srv == nil {
		return nil, fmt.Errorf("mcp platform executor requires an MCP server")
	}
	raw := srv.HandleMessage(ctx, json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encode mcp tools/list response: %w", err)
	}

	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations *struct {
					ReadOnlyHint    *bool `json:"readOnlyHint"`
					DestructiveHint *bool `json:"destructiveHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(encoded, &listResp); err != nil {
		return nil, fmt.Errorf("decode mcp tools/list response: %w", err)
	}
	if listResp.Error != nil {
		return nil, fmt.Errorf("mcp tools/list failed: %s", listResp.Error.Message)
	}

	tools := make([]PlatformTool, 0, len(listResp.Result.Tools))
	for _, t := range listResp.Result.Tools {
		schema := t.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object","properties":{}}`)
		}
		readOnly := false
		destructive := false
		if t.Annotations != nil {
			if t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint {
				readOnly = true
			}
			if t.Annotations.DestructiveHint != nil && *t.Annotations.DestructiveHint {
				destructive = true
			}
		}
		tools = append(tools, PlatformTool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: schema,
			ReadOnly:    readOnly,
			Destructive: destructive,
		})
	}
	return &MCPPlatformExecutor{srv: srv, tools: tools}, nil
}

// Tools returns the platform tools discovered on the wrapped MCP server.
func (e *MCPPlatformExecutor) Tools() []PlatformTool {
	return append([]PlatformTool(nil), e.tools...)
}

// Execute invokes name on the wrapped MCP server directly in-process.
func (e *MCPPlatformExecutor) Execute(ctx context.Context, name string, input json.RawMessage) (string, error) {
	args := input
	if len(strings.TrimSpace(string(args))) == 0 {
		args = json.RawMessage(`{}`)
	}

	reqBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": json.RawMessage(args),
		},
	})
	if err != nil {
		return "", fmt.Errorf("marshal mcp tools/call request: %w", err)
	}

	raw := e.srv.HandleMessage(ctx, reqBody)
	encoded, err := json.Marshal(raw)
	if err != nil {
		return "", fmt.Errorf("encode mcp tools/call response: %w", err)
	}

	var callResp struct {
		Result *struct {
			IsError bool `json:"isError"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(encoded, &callResp); err != nil {
		return "", fmt.Errorf("decode mcp tools/call response: %w", err)
	}
	if callResp.Error != nil {
		return "", fmt.Errorf("%s", callResp.Error.Message)
	}
	if callResp.Result == nil {
		return "", fmt.Errorf("mcp tool %q returned no result", name)
	}

	var parts []string
	for _, c := range callResp.Result.Content {
		if c.Text != "" {
			parts = append(parts, c.Text)
		}
	}
	text := strings.Join(parts, "\n")
	if callResp.Result.IsError {
		if text == "" {
			text = fmt.Sprintf("platform tool %q failed", name)
		}
		return text, fmt.Errorf("%s", text)
	}
	return text, nil
}
