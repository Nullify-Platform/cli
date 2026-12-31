package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
)

type observabilitySource struct {
	ConnectionID string   `json:"connectionId"`
	ID           string   `json:"id"`
	ProviderID   string   `json:"providerId"`
	Provider     string   `json:"provider"`
	InstanceKey  string   `json:"instanceKey"`
	Name         string   `json:"name"`
	Capability   string   `json:"capability"`
	Signals      []string `json:"signals"`
	Status       string   `json:"status"`
}

func (s observabilitySource) id() string {
	if s.ConnectionID != "" {
		return s.ConnectionID
	}
	return s.ID
}

func registerListTelemetrySourcesTool(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_list_telemetry_sources",
			mcp.WithDescription("List configured observability and telemetry connections for the organization."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			data, err := doAPIGet(ctx, c, "/admin/observability/sources", nil)
			return wrapRaw(data, err)
		},
	)
}

func registerObservabilityTools(s *server.MCPServer, c *api.Client) {
	registerListTelemetrySourcesTool(s, c)

	s.AddTool(
		readOnlyTool("nullify_search_logs",
			mcp.WithDescription("Search logs across a connected observability provider. Omit connection_id to use the first configured log source."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Log search query in the provider's syntax")),
			mcp.WithString("connection_id", mcp.Description("Observability connection ID from nullify_list_telemetry_sources")),
			mcp.WithString("start", mcp.Description("RFC 3339 start time (defaults to 1 hour ago)")),
			mcp.WithString("end", mcp.Description("RFC 3339 end time (defaults to now)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return runObservabilitySearch(ctx, c, req.GetArguments(), "logs", time.Hour)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_search_traces",
			mcp.WithDescription("Search distributed traces across a connected observability provider. Omit connection_id to use the first configured trace source."),
			mcp.WithString("query", mcp.Required(), mcp.Description("Trace search query in the provider's syntax")),
			mcp.WithString("connection_id", mcp.Description("Observability connection ID from nullify_list_telemetry_sources")),
			mcp.WithString("start", mcp.Description("RFC 3339 start time (defaults to 1 hour ago)")),
			mcp.WithString("end", mcp.Description("RFC 3339 end time (defaults to now)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return runObservabilitySearch(ctx, c, req.GetArguments(), "traces", time.Hour)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_trace",
			mcp.WithDescription("Fetch spans for a specific distributed trace ID from a connected observability provider."),
			mcp.WithString("trace_id", mcp.Required(), mcp.Description("Distributed trace ID to look up")),
			mcp.WithString("connection_id", mcp.Description("Observability connection ID from nullify_list_telemetry_sources")),
			mcp.WithString("start", mcp.Description("RFC 3339 start time (defaults to 1 hour ago; backend max window is 1 hour)")),
			mcp.WithString("end", mcp.Description("RFC 3339 end time (defaults to now)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			traceID := strings.TrimSpace(getStringArg(args, "trace_id"))
			if traceID == "" {
				return toolError(errors.New("trace_id is required")), nil
			}
			if err := checkSecretInput("trace_id", traceID); err != nil {
				return toolError(err), nil
			}
			return executeObservabilitySearch(ctx, c, args, "trace", "", traceID, time.Hour)
		},
	)
}

func runObservabilitySearch(ctx context.Context, c *api.Client, args map[string]any, signal string, defaultLookback time.Duration) (*mcp.CallToolResult, error) {
	query := strings.TrimSpace(getStringArg(args, "query"))
	if query == "" {
		return toolError(errors.New("query is required")), nil
	}
	if err := checkSecretInput("query", query); err != nil {
		return toolError(err), nil
	}
	return executeObservabilitySearch(ctx, c, args, signal, query, "", defaultLookback)
}

func executeObservabilitySearch(ctx context.Context, c *api.Client, args map[string]any, signal, query, traceID string, defaultLookback time.Duration) (*mcp.CallToolResult, error) {
	if defaultLookback > time.Hour {
		defaultLookback = time.Hour
	}

	connID := strings.TrimSpace(getStringArg(args, "connection_id"))
	if connID == "" {
		resolved, err := resolveObservabilityConnectionID(ctx, c, signal)
		if err != nil {
			return toolError(err), nil
		}
		connID = resolved
	}

	now := time.Now().UTC()
	start := strings.TrimSpace(getStringArg(args, "start"))
	if start == "" {
		start = now.Add(-defaultLookback).Format(time.RFC3339)
	}
	end := strings.TrimSpace(getStringArg(args, "end"))
	if end == "" {
		end = now.Format(time.RFC3339)
	}

	return wrapTyped(c.CreateAdminIntegrationsConnectionsConnectionIdObservabilitySearch(ctx, api.CreateAdminIntegrationsConnectionsConnectionIdObservabilitySearchInput{
		ConnectionID: connID,
		Signal:       signal,
		Query:        query,
		TraceID:      traceID,
		Start:        start,
		End:          end,
	}))
}

func resolveObservabilityConnectionID(ctx context.Context, c *api.Client, signal string) (string, error) {
	data, err := doAPIGet(ctx, c, "/admin/observability/sources", nil)
	if err != nil {
		return "", fmt.Errorf("list telemetry sources: %w", err)
	}

	sources, err := parseObservabilitySources(data)
	if err != nil {
		return "", err
	}

	var fallback string
	for _, src := range sources {
		id := src.id()
		if id == "" {
			continue
		}
		if fallback == "" {
			fallback = id
		}
		for _, sig := range src.Signals {
			if strings.EqualFold(sig, signal) || (strings.EqualFold(signal, "trace") && strings.EqualFold(sig, "traces")) {
				return id, nil
			}
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", errors.New("no observability telemetry source is configured for this organization")
}

func parseObservabilitySources(data []byte) ([]observabilitySource, error) {
	var envelope struct {
		Sources     []observabilitySource `json:"sources"`
		Connections []observabilitySource `json:"connections"`
	}
	if err := json.Unmarshal(data, &envelope); err == nil {
		if len(envelope.Sources) > 0 {
			return envelope.Sources, nil
		}
		if len(envelope.Connections) > 0 {
			return envelope.Connections, nil
		}
	}

	var list []observabilitySource
	if err := json.Unmarshal(data, &list); err == nil {
		return list, nil
	}
	return nil, nil
}
