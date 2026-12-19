package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
)

func registerAssetGraphTools(s *server.MCPServer, c *api.Client) {
	s.AddTool(
		readOnlyTool("nullify_get_asset_neighbourhood",
			mcp.WithDescription("Get the local neighbourhood (connected nodes and edges) around a node in the asset graph."),
			mcp.WithString("node_id", mcp.Required(), mcp.Description("Asset graph node ID")),
			mcp.WithNumber("depth", mcp.Description("Graph traversal depth (optional)")),
			mcp.WithNumber("limit", mcp.Description("Max neighbouring nodes (optional)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			nodeID := strings.TrimSpace(getStringArg(args, "node_id"))
			if nodeID == "" {
				return toolError(errors.New("node_id is required")), nil
			}
			params := url.Values{}
			if depth := getIntArg(args, "depth", 0); depth > 0 {
				params.Set("depth", strconv.Itoa(depth))
			}
			if limit := getIntArg(args, "limit", 0); limit > 0 {
				params.Set("limit", strconv.Itoa(limit))
			}

			data, err := doAPIGet(ctx, c, "/context/asset-graph/nodes/"+url.PathEscape(nodeID)+"/neighbourhood", params)
			if err != nil && isHTTPStatus(err, http.StatusNotFound) {
				out, fallbackErr := c.ListContextAssetGraphSubgraph(ctx, api.ListContextAssetGraphSubgraphInput{
					RootNodeID: &nodeID,
					Depth:      optionalPositive(getIntArg(args, "depth", 0)),
					MaxNodes:   optionalPositive(getIntArg(args, "limit", 0)),
				})
				if fallbackErr == nil {
					return wrapTyped(out, nil)
				}
			}
			return wrapRaw(data, err)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_asset_reachability",
			mcp.WithDescription("Check whether an asset graph node is reachable from the internet and return its ingress paths."),
			mcp.WithString("node_id", mcp.Required(), mcp.Description("Asset graph node ID")),
			mcp.WithNumber("port", mcp.Description("Optional destination port filter")),
			mcp.WithString("protocol", mcp.Description("Optional protocol filter (e.g. tcp, udp)")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			nodeID := strings.TrimSpace(getStringArg(args, "node_id"))
			if nodeID == "" {
				return toolError(errors.New("node_id is required")), nil
			}
			params := url.Values{}
			if port := getIntArg(args, "port", 0); port > 0 {
				params.Set("port", strconv.Itoa(port))
			}
			if proto := strings.TrimSpace(getStringArg(args, "protocol")); proto != "" {
				params.Set("protocol", proto)
			}

			data, err := doAPIGet(ctx, c, "/context/asset-graph/nodes/"+url.PathEscape(nodeID)+"/reachability", params)
			if err != nil && isHTTPStatus(err, http.StatusNotFound) {
				out, fallbackErr := c.ListContextAssetGraphReachability(ctx, api.ListContextAssetGraphReachabilityInput{
					NodeID:   &nodeID,
					Port:     optionalPositive(getIntArg(args, "port", 0)),
					Protocol: optionalString(getStringArg(args, "protocol")),
				})
				if fallbackErr == nil {
					return wrapTyped(out, nil)
				}
			}
			return wrapRaw(data, err)
		},
	)

	s.AddTool(
		readOnlyTool("nullify_get_attack_paths",
			mcp.WithDescription("List attack paths in the asset graph, optionally scoped to a specific node or critical findings."),
			mcp.WithString("node_id", mcp.Description("Optional asset graph node ID to filter attack paths")),
			mcp.WithBoolean("has_critical_finding", mcp.Description("Only return attack paths involving a critical finding")),
			mcp.WithString("terminal_node_kind", mcp.Description("Optional terminal node kind filter")),
			mcp.WithNumber("limit", mcp.Description("Max attack paths to return")),
			mcp.WithNumber("offset", mcp.Description("Offset for pagination")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := req.GetArguments()
			in := api.ListContextAssetGraphAttackPathsInput{
				NodeID: optionalString(getStringArg(args, "node_id")),
				Limit:  optionalPositive(getIntArg(args, "limit", 0)),
				Offset: optionalPositive(getIntArg(args, "offset", 0)),
			}
			if hasCrit, ok := getBoolArg(args, "has_critical_finding"); ok {
				in.HasCriticalFinding = &hasCrit
			}
			if kind := strings.TrimSpace(getStringArg(args, "terminal_node_kind")); kind != "" {
				val := models.EndpointsAttackPathTerminalNodeKind(kind)
				in.TerminalNodeKind = &val
			}
			return wrapTyped(c.ListContextAssetGraphAttackPaths(ctx, in))
		},
	)
}
