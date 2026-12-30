package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"
)

// countQuery is the part of a findings count request that the posture test reads.
type countQuery struct {
	Query struct {
		Type           []string `json:"type"`
		Severity       []string `json:"severity"`
		IsResolved     *bool    `json:"isResolved"`
		IsPushWorkflow *bool    `json:"isPushWorkflow"`
		MetricState    []string `json:"metricState"`
		Page           int      `json:"page"`
		PageSize       int      `json:"pageSize"`
		Repository     []string `json:"repository"`
	} `json:"query"`
}

func TestPostureSummaryReportsTotalsByTypeAndSeverity(t *testing.T) {
	totals := map[string]int{"Code/CRITICAL": 2, "Code/HIGH": 5, "Code/LOW": 1, "Cloud/MEDIUM": 7, "BugHunt/HIGH": 3}
	ft := &fakeTransport{respond: func(r capturedReq) (int, string) {
		var q countQuery
		_ = json.Unmarshal(r.body, &q)
		if strings.Join(q.Query.Type, ",") == "Pentest" {
			return 500, `{"message":"boom"}`
		}
		total := totals[strings.Join(q.Query.Type, ",")+"/"+strings.Join(q.Query.Severity, ",")]
		return 200, `{"findings":[{}],"total":` + itoa(total) + `,"hasMoreData":true}`
	}}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerCompositeTools(s, testClient(ft), Defaults{})

	result := callFindingTool(t, s, "get_security_posture_summary", nil)

	require.False(t, result.IsError, result.Content)
	var summary postureSummary
	require.NoError(t, json.Unmarshal([]byte(result.Content[0].(mcp.TextContent).Text), &summary))

	require.False(t, summary.Complete, "a failed count makes the summary incomplete")
	require.Equal(t, 18, summary.Total)
	require.Equal(t, map[string]int{"critical": 2, "high": 8, "medium": 7, "low": 1}, summary.BySeverity)

	byType := map[string]postureType{}
	for _, entry := range summary.Types {
		byType[entry.Type] = entry
	}
	require.Len(t, byType, len(scannerTypes))
	require.Equal(t, postureType{Type: "sast", Total: 8, BySeverity: map[string]int{"critical": 2, "high": 5, "medium": 0, "low": 1}}, byType["sast"])
	require.Equal(t, 3, byType["bughunt"].Total)
	require.Equal(t, 7, byType["cspm"].Total)
	require.NotEmpty(t, byType["pentest"].Error)
	require.Zero(t, byType["pentest"].Total)

	require.Len(t, ft.requests, len(scannerTypes)*len(postureSeverities))
	for _, r := range ft.requests {
		require.Equal(t, "POST", r.method)
		require.Equal(t, "/admin/findings", r.path, "no call lists findings")
		var q countQuery
		require.NoError(t, json.Unmarshal(r.body, &q))
		require.Equal(t, 1, q.Query.PageSize, "every call reads one finding")
		require.NotNil(t, q.Query.IsResolved)
		require.False(t, *q.Query.IsResolved, "only open findings are counted")
		require.Equal(t, []string{"open", "fix_pending_verification"}, q.Query.MetricState, "open is what the dashboard counts as open")
		require.NotNil(t, q.Query.IsPushWorkflow)
		require.True(t, *q.Query.IsPushWorkflow, "PR-branch findings are excluded")
		require.Len(t, q.Query.Severity, 1)
	}
}

func TestPostureSummaryUsesTheDefaultRepository(t *testing.T) {
	ft := &fakeTransport{respond: func(capturedReq) (int, string) {
		return 200, `{"findings":[],"total":0,"hasMoreData":false}`
	}}
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerCompositeTools(s, testClient(ft), Defaults{Repository: "acme/widgets"})

	result := callFindingTool(t, s, "get_security_posture_summary", nil)

	require.False(t, result.IsError, result.Content)
	require.Contains(t, result.Content[0].(mcp.TextContent).Text, `"repository": "acme/widgets"`, "the result says which repository it counted")
	for _, r := range ft.requests {
		var q countQuery
		require.NoError(t, json.Unmarshal(r.body, &q))
		switch strings.Join(q.Query.Type, ",") {
		case "Cloud", "BugHunt":
			require.Nil(t, q.Query.Repository)
		default:
			require.Equal(t, []string{"acme/widgets", "widgets"}, q.Query.Repository)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestRepositoryScopeOfFindingTools(t *testing.T) {
	tests := []struct {
		name         string
		tool         string
		defaults     Defaults
		args         map[string]any
		wantError    bool
		wantRequests bool
		wantRepo     []string
		wantPageSize int
		wantText     []string
		never        []string
	}{
		{
			name:      "findings for repo with no repository on a server with no default is refused",
			tool:      "get_findings_for_repo",
			args:      map[string]any{},
			wantError: true,
			wantText:  []string{"repository is required"},
		},
		{
			name:         "findings for repo uses the default repository",
			tool:         "get_findings_for_repo",
			defaults:     Defaults{Repository: "acme/widgets"},
			args:         map[string]any{},
			wantRequests: true,
			wantRepo:     []string{"acme/widgets", "widgets"},
			wantPageSize: 20,
			wantText:     []string{`"scope":"repository acme/widgets, the default`},
		},
		{
			name:         "findings for every repository are capped and compact",
			tool:         "get_findings_for_repo",
			args:         map[string]any{"repository": "*", "limit": 500},
			wantRequests: true,
			wantPageSize: 50,
			wantText:     []string{`"scope":"every repository"`, `{"id":"f1","type":"Code","priority":"URGENT","severity":"HIGH","title":"SQL injection","location":"app/db.go:42","repository":"acme/app"}`},
			never:        []string{"responseBody", "CVE-1"},
		},
		{
			name:         "posture says it used the default repository",
			tool:         "get_security_posture_summary",
			defaults:     Defaults{Repository: "acme/widgets"},
			args:         map[string]any{},
			wantRequests: true,
			wantRepo:     []string{"acme/widgets", "widgets"},
			wantPageSize: 1,
			wantText:     []string{`"scope": "repo"`, `"repository": "acme/widgets"`, `"scopeDetail": "repository acme/widgets, the default this server started with.`},
		},
		{
			name:         "posture for every repository",
			tool:         "get_security_posture_summary",
			defaults:     Defaults{Repository: "acme/widgets"},
			args:         map[string]any{"repository": "*"},
			wantRequests: true,
			wantPageSize: 1,
			wantText:     []string{`"scope": "org"`, `"scopeDetail": "every repository"`},
			never:        []string{`"repository"`},
		},
		{
			name:         "posture for another repository",
			tool:         "get_security_posture_summary",
			args:         map[string]any{"repository": "acme/api"},
			wantRequests: true,
			wantRepo:     []string{"acme/api", "api"},
			wantPageSize: 1,
			wantText:     []string{`"scope": "repo"`, `"repository": "acme/api"`},
		},
		{
			name:         "posture with scope org counts every repository",
			tool:         "get_security_posture_summary",
			defaults:     Defaults{Repository: "acme/widgets"},
			args:         map[string]any{"scope": "org"},
			wantRequests: true,
			wantPageSize: 1,
			wantText:     []string{`"scope": "org"`},
			never:        []string{`"repository"`},
		},
		{
			name:      "posture with scope org and a repository is refused",
			tool:      "get_security_posture_summary",
			args:      map[string]any{"scope": "org", "repository": "acme/api"},
			wantError: true,
			wantText:  []string{"scope org counts every repository"},
		},
		{
			name:      "posture with scope repo and no repository on a server with no default is refused",
			tool:      "get_security_posture_summary",
			args:      map[string]any{"scope": "repo"},
			wantError: true,
			wantText:  []string{"repository is required"},
		},
		{
			name:         "posture with scope repo uses the default repository",
			tool:         "get_security_posture_summary",
			defaults:     Defaults{Repository: "acme/widgets"},
			args:         map[string]any{"scope": "repo"},
			wantRequests: true,
			wantRepo:     []string{"acme/widgets", "widgets"},
			wantPageSize: 1,
			wantText:     []string{`"scope": "repo"`, `"repository": "acme/widgets"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ft := &fakeTransport{respond: func(capturedReq) (int, string) {
				return 200, `{"findings":[{"id":"f1","type":"Code","title":"SQL injection","severity":"HIGH","effectivePriority":"URGENT","repository":"acme/app","filePath":"app/db.go","startLine":42,"responseBody":"<html>very large</html>",` +
					`"vulnerabilitiesCVEIds":["CVE-1","CVE-2","CVE-3","CVE-4","CVE-5","CVE-6","CVE-7","CVE-8","CVE-9","CVE-10","CVE-11","CVE-12"]}],"total":1,"hasMoreData":false}`
			}}
			s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
			registerCompositeTools(s, testClient(ft), tt.defaults)

			result := callFindingTool(t, s, tt.tool, tt.args)

			text := result.Content[0].(mcp.TextContent).Text
			require.Equal(t, tt.wantError, result.IsError, text)
			require.Equal(t, tt.wantRequests, len(ft.requests) > 0)
			for _, want := range tt.wantText {
				require.Contains(t, text, want)
			}
			for _, never := range tt.never {
				require.NotContains(t, text, never)
			}
			for _, r := range ft.requests {
				var q countQuery
				require.NoError(t, json.Unmarshal(r.body, &q))
				require.Equal(t, tt.wantPageSize, q.Query.PageSize)
				noRepository := map[string]bool{"Cloud": true, "BugHunt": true}[strings.Join(q.Query.Type, ",")]
				require.Equal(t, map[bool][]string{false: tt.wantRepo}[noRepository], q.Query.Repository)
			}
		})
	}
}
