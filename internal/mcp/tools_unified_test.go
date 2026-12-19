package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

func callFindingTool(t *testing.T, s *server.MCPServer, name string, args map[string]any) mcp.CallToolResult {
	t.Helper()
	message, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	})
	require.NoError(t, err)

	raw, err := json.Marshal(s.HandleMessage(context.Background(), message))
	require.NoError(t, err)

	var response struct {
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(raw, &response))
	result, err := mcp.ParseCallToolResult(&response.Result)
	require.NoError(t, err)
	return *result
}

func TestFindingTools(t *testing.T) {
	falsePositive := map[string]any{"type": "cspm", "id": "f1", "allowlist_type": "UserFalsePositive", "reason": "public by design"}

	tests := []struct {
		name     string
		tool     string
		args     map[string]any
		isError  bool
		requests []capturedReq
	}{
		{
			name: "allowlist cspm", tool: "nullify_allowlist_finding", args: falsePositive,
			requests: []capturedReq{{"POST", "/cspm/findings/f1/allowlist", []byte(`{"allowlistReason":"public by design","allowlistType":"UserFalsePositive"}`)}},
		},
		{
			name: "unallowlist cspm", tool: "nullify_unallowlist_finding", args: map[string]any{"type": "cspm", "id": "f1", "reason": "reopen"},
			requests: []capturedReq{{"POST", "/cspm/findings/f1/unallowlist", []byte(`{"unallowlistReason":"reopen"}`)}},
		},
		{
			name: "allowlist bughunt sends the type", tool: "nullify_allowlist_finding", args: map[string]any{"type": "bughunt", "id": "f1", "allowlist_type": "UserOther", "reason": "r"},
			requests: []capturedReq{{"POST", "/dast/bughunt/findings/f1/allowlist", []byte(`{"allowlistReason":"r","allowlistType":"UserOther"}`)}},
		},
		{
			name: "unallowlist bughunt", tool: "nullify_unallowlist_finding", args: map[string]any{"type": "bughunt", "id": "f1", "reason": "r"},
			requests: []capturedReq{{"POST", "/dast/bughunt/findings/f1/unallowlist", []byte(`{"unallowlistReason":"r"}`)}},
		},
		{
			name: "archive cspm", tool: "nullify_archive_finding", args: map[string]any{"type": "cspm", "id": "f1"},
			requests: []capturedReq{{"POST", "/cspm/findings/f1/archive", []byte(`{}`)}},
		},
		{
			name: "mark false positive", tool: "nullify_mark_false_positive", args: map[string]any{"type": "cspm", "id": "f1", "reason": "r"},
			requests: []capturedReq{{"POST", "/cspm/findings/f1/mark-false-positive", []byte(`{"falsePositiveReason":"r"}`)}},
		},
		{
			name: "triage cspm", tool: "nullify_get_finding_triage", args: map[string]any{"type": "cspm", "id": "f1"},
			requests: []capturedReq{{"GET", "/cspm/findings/f1/triage", nil}},
		},
		{
			name: "delete ticket", tool: "nullify_delete_ticket", args: map[string]any{"type": "scpm", "id": "f1"},
			requests: []capturedReq{{"DELETE", "/scpm/findings/f1/ticket", nil}},
		},
		{
			name: "submit feedback", tool: "nullify_submit_finding_feedback", args: map[string]any{"id": "f1", "verdict": "wrong", "comment": "not reachable"},
			requests: []capturedReq{{"POST", "/findings/f1/feedback", []byte(`{"commentText":"not reachable","verdict":"wrong"}`)}},
		},
		{
			name: "get feedback", tool: "nullify_get_finding_feedback", args: map[string]any{"id": "f1"},
			requests: []capturedReq{{"GET", "/findings/f1/feedback", nil}},
		},
		{name: "allowlist without a type sends nothing", tool: "nullify_allowlist_finding", args: map[string]any{"type": "cspm", "id": "f1", "reason": "r"}, isError: true},
		{name: "allowlist without a reason sends nothing", tool: "nullify_allowlist_finding", args: map[string]any{"type": "cspm", "id": "f1", "allowlist_type": "UserFixed"}, isError: true},
		{name: "archive on sast sends nothing", tool: "nullify_archive_finding", args: map[string]any{"type": "sast", "id": "f1"}, isError: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerUnifiedTools(s, testClient(ft), Defaults{})
			registerFindingWriteTools(s, testClient(ft))

			result := callFindingTool(t, s, tt.tool, tt.args)

			require.Equal(t, tt.isError, result.IsError)
			require.Equal(t, tt.requests, ft.requests)
		})
	}
}

func TestSearchToolReportsCompleteness(t *testing.T) {
	page2 := encodeCursor(cursor{Page: 2, Size: 1})
	tests := []struct {
		name string
		args map[string]any
		body string
		want string
		sent []string
	}{
		{
			name: "scpm uses its API type and an empty result is reported as complete",
			args: map[string]any{"type": "scpm"},
			body: `{"findings":[],"total":0,"hasMoreData":false,"page":1}`,
			want: `{"findings":[],"total":0,"returned":0,"truncated":false}`,
			sent: []string{`"type":["SupplyChain"]`, `"page":1`, `"pageSize":20`},
		},
		{
			name: "a cut-off result is reported as truncated with the cursor of the next page",
			args: map[string]any{"type": "cspm", "limit": 1},
			body: `{"findings":[{}],"total":9,"hasMoreData":true,"page":1}`,
			want: `{"findings":[{"id":"","type":"","title":""}],"total":9,"returned":1,"truncated":true,"next_cursor":"` + page2 + `"}`,
			sent: []string{`"type":["Cloud"]`, `"pageSize":1`},
		},
		{
			name: "a cursor reads its page",
			args: map[string]any{"cursor": page2},
			body: `{"findings":[{}],"total":2,"hasMoreData":false,"page":2}`,
			want: `{"findings":[{"id":"","type":"","title":""}],"total":2,"returned":1,"truncated":false}`,
			sent: []string{`"page":2`, `"pageSize":1`},
		},
		{
			name: "priority is sent as the priority label and the page size is at most 50",
			args: map[string]any{"priority": "important", "limit": 100},
			body: `{"findings":[],"total":0,"hasMoreData":false,"page":1}`,
			want: `{"findings":[],"total":0,"returned":0,"truncated":false}`,
			sent: []string{`"priorityLabel":["IMPORTANT"]`, `"pageSize":50`},
		},
		{
			name: "a row has the main fields only",
			args: map[string]any{},
			body: `{"findings":[{"id":"d1","type":"Dependencies","title":"lodash@4.17.20","aiTitle":"Prototype pollution in lodash merge","severity":"HIGH","priorityLabel":"IMPORTANT","filePath":"package.json","package":"lodash","version":"4.17.20","repository":"acme/web","responseBody":"x"}],"total":1,"hasMoreData":false}`,
			want: `{"findings":[{"id":"d1","type":"Dependencies","priority":"IMPORTANT","severity":"HIGH","title":"Prototype pollution in lodash merge","location":"package.json lodash@4.17.20","repository":"acme/web"}],"total":1,"returned":1,"truncated":false}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(capturedReq) (int, string) { return 200, tt.body }}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerUnifiedTools(s, testClient(ft), Defaults{})

			result := callFindingTool(t, s, "nullify_search_findings", tt.args)

			require.False(t, result.IsError)
			text, ok := result.Content[0].(mcp.TextContent)
			require.True(t, ok)
			require.JSONEqf(t, tt.want, text.Text, "tool result %s", text.Text)
			require.Len(t, ft.requests, 1)
			for _, sent := range tt.sent {
				require.Contains(t, string(ft.requests[0].body), sent)
			}
		})
	}
}

func TestSearchToolRefusesBadArguments(t *testing.T) {
	tests := []struct {
		name string
		args map[string]any
		want string
	}{
		{name: "a cursor of get_findings_for_repo", args: map[string]any{"cursor": encodeCursor(cursor{Scope: "sast", Page: 2, Size: 1})}, want: "invalid cursor"},
		{name: "a cursor with a page size over the maximum", args: map[string]any{"cursor": encodeCursor(cursor{Page: 2, Size: 500})}, want: "invalid cursor"},
		{name: "an unknown priority", args: map[string]any{"priority": "p1"}, want: "invalid priority"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerUnifiedTools(s, testClient(ft), Defaults{})

			result := callFindingTool(t, s, "nullify_search_findings", tt.args)

			require.True(t, result.IsError)
			require.Contains(t, result.Content[0].(mcp.TextContent).Text, tt.want)
			require.Empty(t, ft.requests)
		})
	}
}

func TestFixToolStartsTheRunAndReturns(t *testing.T) {
	ft := &fakeTransport{respond: func(capturedReq) (int, string) {
		return 200, `{"autoFixState":"in_progress_requested","runId":"r1"}`
	}}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerFindingWriteTools(s, testClient(ft))

	result := callFindingTool(t, s, "nullify_fix_finding", map[string]any{"type": "sast", "id": "f1"})

	require.False(t, result.IsError)
	require.JSONEq(t, `{"state":"in_progress_requested","run_id":"r1","check_with":"nullify_get_fix_status"}`, result.Content[0].(mcp.TextContent).Text)
	require.Equal(t, []capturedReq{{"POST", "/sast/findings/f1/autofix/fix", []byte(`{}`)}}, ft.requests)
}

func TestFindingsForRepo(t *testing.T) {
	sastPage2 := encodeCursor(cursor{Scope: "sast", Page: 2, Size: 1})
	tests := []struct {
		name    string
		args    map[string]any
		wantErr bool
		want    []string
		never   []string
		sent    []string
		notSent []string
		calls   int
	}{
		{
			name:    "cloud and bug hunt findings have no repository",
			args:    map[string]any{"repository": "acme/app", "limit": 1},
			want:    []string{`{"type":"cspm","note":"Not listed: these findings have no repository."}`, `{"type":"bughunt","note":"Not listed: these findings have no repository."}`},
			notSent: []string{`"Cloud"`, `"BugHunt"`},
			calls:   6,
		},
		{
			name:  "a type with more rows gives a cursor for its next page",
			args:  map[string]any{"repository": "acme/app", "limit": 1},
			want:  []string{`"truncated":true`, `"total":9`, `"returned":1`, `"next_cursor":"` + sastPage2 + `"`},
			sent:  []string{`"page":1`, `"pageSize":1`},
			calls: 6,
		},
		{
			name:  "a cursor reads the next page of its type only",
			args:  map[string]any{"repository": "acme/app", "cursor": sastPage2},
			want:  []string{`"types":[{"type":"sast"`},
			never: []string{`"sca_dependencies"`},
			sent:  []string{`"page":2`, `"pageSize":1`, `"type":["Code"]`},
			calls: 1,
		},
		{
			name:  "one type and a priority",
			args:  map[string]any{"repository": "acme/app", "type": "secrets", "priority": "urgent"},
			sent:  []string{`"priorityLabel":["URGENT"]`, `"pageSize":20`},
			calls: 1,
		},
		{
			name:  "the page size is at most 50",
			args:  map[string]any{"repository": "*", "type": "sast", "limit": 500},
			sent:  []string{`"pageSize":50`},
			calls: 1,
		},
		{name: "a cursor of another type is refused", args: map[string]any{"repository": "acme/app", "type": "secrets", "cursor": sastPage2}, wantErr: true, want: []string{"the cursor belongs to another finding type"}},
		{name: "a cursor that no tool returned is refused", args: map[string]any{"repository": "acme/app", "cursor": "page-2"}, wantErr: true, want: []string{"invalid cursor"}},
		{name: "an unknown priority is an error of its type", args: map[string]any{"repository": "acme/app", "type": "sast", "priority": "critical"}, want: []string{`"error":"invalid priority \"critical\"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(capturedReq) (int, string) {
				return 200, `{"findings":[{"id":"f1","type":"Code","title":"t"}],"total":9,"hasMoreData":true}`
			}}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerCompositeTools(s, testClient(ft), Defaults{})

			result := callFindingTool(t, s, "get_findings_for_repo", tt.args)

			text := result.Content[0].(mcp.TextContent).Text
			require.Equal(t, tt.wantErr, result.IsError, text)
			require.Len(t, ft.requests, tt.calls)
			for _, want := range tt.want {
				require.Contains(t, text, want)
			}
			for _, never := range tt.never {
				require.NotContains(t, text, never)
			}
			for _, r := range ft.requests {
				for _, sent := range tt.sent {
					require.Contains(t, string(r.body), sent)
				}
				for _, notSent := range tt.notSent {
					require.NotContains(t, string(r.body), notSent)
				}
			}
		})
	}
}

func TestValidToolSets(t *testing.T) {
	require.ElementsMatch(t, []string{"default", "all", "minimal", "findings", "admin", "dev", "sec", "findings-write", "default-write", "selfhosted", "selfhosted-write"}, ValidToolSets())
}
