package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	mcpgo "github.com/mark3labs/mcp-go/mcp"

	climcp "github.com/nullify-platform/cli/internal/mcp"
)

type toolCase struct {
	name string
	args map[string]any
}

func writeToolCases(t mcpgo.Tool) ([]toolCase, string) {
	args := map[string]any{}
	switch t.Name {
	case "nullify_allowlist_finding":
		args["allowlist_type"] = "UserAssumeRisk"
		args["reason"] = "Compatibility fixture"
	case "nullify_unallowlist_finding":
		args["reason"] = "Compatibility fixture"
	case "nullify_archive_finding", "nullify_unarchive_finding", "nullify_mark_false_positive", "nullify_unmark_false_positive", "nullify_create_ticket", "nullify_delete_ticket", "nullify_fix_finding":
	case "nullify_submit_finding_feedback":
		args = map[string]any{"id": shapeArg, "verdict": "helpful", "comment": "Compatibility fixture"}
	case "start_pentest":
		args["application_id"] = shapeArg
	case "stop_pentest_scan":
		args["scan_id"] = shapeArg
	case "nullify_start_cloud_scan":
		args = map[string]any{"provider": "AWS", "account_ids": []string{shapeArg}}
	case "nullify_create_threat_investigation":
		args = map[string]any{"title": "Compatibility fixture", "description": "Fixture", "severity": "high", "advice": "Fixture", "ecosystem": "npm", "keywords": "fixture", "cvss": 7.0, "cve_ids": "CVE-2000-0001", "article_links": "https://example.invalid/fixture"}
	case "nullify_request_package_exception":
		args = map[string]any{"ecosystem": "npm", "name": "compat-package", "version": "1.0.0"}
	case "nullify_save_memory":
		args = map[string]any{"content": "Compatibility fixture", "title": "Fixture"}
	case "nullify_retract_memory":
		args = map[string]any{"memory_id": shapeArg, "reason": "Compatibility fixture"}
	default:
		return nil, "no write fixture for this tool"
	}

	if _, ok := t.InputSchema.Properties["reason"]; ok {
		args["reason"] = "Compatibility fixture"
	}
	if property, ok := t.InputSchema.Properties["type"]; ok {
		data, err := json.Marshal(property)
		if err != nil {
			return nil, "cannot read type schema"
		}
		var schema struct {
			Enum []string `json:"enum"`
		}
		if err := json.Unmarshal(data, &schema); err != nil || len(schema.Enum) == 0 {
			return nil, "type has no supported enum fixture"
		}
		args["id"] = shapeArg
		var cases []toolCase
		for _, value := range schema.Enum {
			variant := maps.Clone(args)
			variant["type"] = value
			cases = append(cases, toolCase{name: t.Name + "/" + value, args: variant})
		}
		for _, required := range t.InputSchema.Required {
			if required != "type" {
				if _, ok := args[required]; !ok {
					return nil, "no fixture for required argument: " + required
				}
			}
		}
		return cases, ""
	}
	for _, required := range t.InputSchema.Required {
		if _, ok := args[required]; !ok {
			return nil, "no fixture for required argument: " + required
		}
	}
	return []toolCase{{name: t.Name, args: args}}, ""
}

func checkMCPWriteBinary(ctx context.Context, bin string, snapshot []climcp.ToolEntry, shape *shapeChecker, home string, timeout time.Duration) ([]Result, error) {
	home, err := os.MkdirTemp(home, "mcp-home-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	c, err := client.NewStdioMCPClientWithOptions(bin, nil, []string{"mcp", "serve", "--tools", string(climcp.ToolSetAll)}, transport.WithCommandFunc(func(ctx context.Context, command string, _ []string, args []string) (*exec.Cmd, error) {
		cmd := exec.CommandContext(ctx, command, args...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "NULLIFY_TOKEN=" + shapeToken, "NULLIFY_CA_BUNDLE=" + shape.capture.caFile, "NULLIFY_DISABLE_AUTOUPDATE=1"}
		_, host := shape.capture.slot()
		cmd.Env = append(cmd.Env, "NULLIFY_HOST="+host)
		return cmd, nil
	}))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if stderr, ok := client.GetStderr(c); ok {
		go func() { _, _ = io.Copy(io.Discard, stderr) }()
	}
	return checkMCPWrites(ctx, c, snapshot, shape, timeout)
}

func checkMCPWrites(ctx context.Context, c *client.Client, snapshot []climcp.ToolEntry, shape *shapeChecker, timeout time.Duration) ([]Result, error) {
	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	init := mcpgo.InitializeRequest{}
	init.Params.ProtocolVersion = mcpgo.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcpgo.Implementation{Name: "nullify-compat-shape", Version: "1"}
	if _, err := c.Initialize(initCtx, init); err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	tools, err := listTools(initCtx, c)
	if err != nil {
		return nil, fmt.Errorf("list tools: %w", err)
	}
	served := map[string]mcpgo.Tool{}
	for _, tool := range tools {
		served[tool.Name] = tool
	}
	var results []Result
	halted := false
	for _, entry := range snapshot {
		if entry.Annotation != "destructive" || !inAllSet(entry) {
			continue
		}
		tool, ok := served[entry.Name]
		if !ok {
			results = append(results, Result{Name: entry.Name, Kind: kindMCPWriteShape, Status: statusFail, Error: "in the tool snapshot but not served"})
			continue
		}
		cases, reason := writeToolCases(tool)
		if reason != "" {
			results = append(results, Result{Name: entry.Name, Kind: kindMCPWriteShape, Status: statusSkip, Error: reason})
			continue
		}
		for _, fixture := range cases {
			if halted {
				results = append(results, Result{Name: fixture.name, Kind: kindMCPWriteShape, Status: statusSkip, Error: "earlier call timed out or was cancelled"})
				continue
			}
			callCtx, cancel := context.WithTimeout(ctx, timeout)
			results = append(results, shape.checkTool(callCtx, c, tool.Name, fixture, timeout))
			halted = callCtx.Err() != nil
			cancel()
		}
	}
	return results, nil
}

func (s *shapeChecker) checkTool(ctx context.Context, c *client.Client, name string, fixture toolCase, timeout time.Duration) Result {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s.capture.drain()
	req := mcpgo.CallToolRequest{}
	req.Params.Name, req.Params.Arguments = name, fixture.args
	start := time.Now()
	res, err := c.CallTool(ctx, req)
	requests := s.capture.drain()
	result := Result{Name: fixture.name, Kind: kindMCPWriteShape, Status: statusFail, DurationMS: time.Since(start).Milliseconds()}
	var problems []string
	wrote := false
	for _, request := range requests {
		problems = append(problems, s.spec.check(request)...)
		wrote = wrote || request.Method != "GET"
	}
	switch {
	case ctx.Err() != nil:
		problems = append(problems, "tool timed out or cancelled")
	case err != nil:
		problems = append(problems, err.Error())
	case res == nil:
		problems = append(problems, "tool returned no result")
	case res.IsError:
		problems = append(problems, toolText(res))
	}
	if !wrote {
		problems = append(problems, "no write request captured")
	}
	if len(problems) == 0 {
		result.Status = statusPass
		return result
	}
	if len(problems) > maxShapeErrors {
		problems = append(problems[:maxShapeErrors], fmt.Sprintf("and %d more", len(problems)-maxShapeErrors))
	}
	result.Error = sanitize(strings.Join(problems, "; "), shapeToken)
	return result
}

func (c *captureServer) drain() []capturedRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	var requests []capturedRequest
	for slot, batch := range c.requests {
		requests = append(requests, batch...)
		delete(c.requests, slot)
	}
	return requests
}
