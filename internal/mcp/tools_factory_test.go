package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func newTestMCPServer(c *api.Client, toolSet ToolSet, d Defaults) *server.MCPServer {
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	registerTools(s, c, toolSet, d)
	return s
}

func TestObservabilityTools(t *testing.T) {
	t.Run("list telemetry sources", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			require.Equal(t, http.MethodGet, req.method)
			require.Equal(t, "/admin/observability/sources", req.path)
			return 200, `{"sources":[{"connectionId":"conn-dd","provider":"datadog","signals":["logs","traces"]}]}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetDev, Defaults{})
		res := callFindingTool(t, s, "nullify_list_telemetry_sources", nil)
		require.False(t, res.IsError, res.Content)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "conn-dd")
	})

	t.Run("search logs auto-discovers source and sets signal=logs", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/admin/observability/sources":
				return 200, `{"sources":[{"connectionId":"conn-loki","provider":"loki","signals":["logs"]}]}`
			case "/admin/integrations/connections/conn-loki/observability/search":
				require.Contains(t, string(req.body), `"signal":"logs"`)
				require.Contains(t, string(req.body), `"query":"level=error"`)
				return 200, `{"limited":false,"rows":[{"excerpt":"boom","service":"api"}]}`
			}
			return 404, `{}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetDev, Defaults{})
		res := callFindingTool(t, s, "nullify_search_logs", map[string]any{"query": "level=error"})
		require.False(t, res.IsError, res.Content)
		require.Len(t, ft.requests, 2)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "boom")
	})

	t.Run("search traces and get trace", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			require.Equal(t, "/admin/integrations/connections/conn-tempo/observability/search", req.path)
			return 200, `{"limited":false,"rows":[{"traceId":"abc123"}]}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetSec, Defaults{})

		res := callFindingTool(t, s, "nullify_search_traces", map[string]any{
			"connection_id": "conn-tempo",
			"query":         "service.name=checkout",
		})
		require.False(t, res.IsError, res.Content)
		require.Contains(t, string(ft.requests[0].body), `"signal":"traces"`)
		require.Contains(t, string(ft.requests[0].body), `"query":"service.name=checkout"`)
		require.NotContains(t, string(ft.requests[0].body), `"traceId"`)

		res = callFindingTool(t, s, "nullify_get_trace", map[string]any{
			"connection_id": "conn-tempo",
			"trace_id":      "deadbeef00112233",
		})
		require.False(t, res.IsError, res.Content)
		require.Contains(t, string(ft.requests[1].body), `"signal":"trace"`)
		require.Contains(t, string(ft.requests[1].body), `"traceId":"deadbeef00112233"`)
		require.Contains(t, string(ft.requests[1].body), `"query":""`)
		require.NotContains(t, string(ft.requests[1].body), `"trace_id=`)
	})

	t.Run("get trace auto-discovers traces source over logs-only source", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/admin/observability/sources":
				return 200, `{"sources":[{"connectionId":"conn-loki","provider":"loki","signals":["logs"]},{"connectionId":"conn-tempo","provider":"tempo","signals":["traces"]}]}`
			case "/admin/integrations/connections/conn-tempo/observability/search":
				require.Contains(t, string(req.body), `"signal":"trace"`)
				require.Contains(t, string(req.body), `"traceId":"deadbeef00112233"`)
				require.Contains(t, string(req.body), `"query":""`)
				return 200, `{"limited":false,"rows":[{"traceId":"deadbeef00112233"}]}`
			}
			return 404, `{}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_get_trace", map[string]any{
			"trace_id": "deadbeef00112233",
		})
		require.False(t, res.IsError, res.Content)
		require.Len(t, ft.requests, 2)
		require.Equal(t, "/admin/integrations/connections/conn-tempo/observability/search", ft.requests[1].path)
	})
}

func TestMemoryAndWaysOfWorkingTools(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		switch req.path {
		case "/context/memories/search":
			return 200, `{"results":[{"memory":{"id":"mem-1","content":"Always run migrations first","memoryType":"KNOWLEDGE"}}]}`
		case "/context/memories/grep":
			return 200, `{"count":1,"memories":[{"id":"mem-2","content":"Use sqlc"}]}`
		case "/context/memories":
			return 200, `{"memory":{"id":"mem-3","content":"New fact"}}`
		case "/context/memories/mem-3/retract":
			return 200, `{"memory":{"id":"mem-3","status":"retracted"}}`
		case "/context/organization":
			return 200, `{"organization":{"name":"Acme Corp"}}`
		}
		return 404, `{}`
	}}
	s := newTestMCPServer(testClient(ft), ToolSetAll, Defaults{Repository: "acme/api"})

	res := callFindingTool(t, s, "nullify_recall_memories", map[string]any{
		"query":          "migrations",
		"repository":     "acme/api",
		"file_path":      "db/migrate.go",
		"finding_id":     "f-9",
		"anchors":        "custom:1",
		"memory_class":   "procedural",
		"min_trust_tier": 2,
	})
	require.False(t, res.IsError, res.Content)
	var searchBody string
	for _, r := range ft.requests {
		if r.path == "/context/memories/search" {
			searchBody = string(r.body)
			break
		}
	}
	require.Contains(t, searchBody, `"repo:acme/api"`)
	require.Contains(t, searchBody, `"file:db/migrate.go"`)
	require.Contains(t, searchBody, `"finding:f-9"`)
	require.Contains(t, searchBody, `"memoryClass":"procedural"`)
	require.Contains(t, searchBody, `"minTrustTier":2`)

	res = callFindingTool(t, s, "nullify_grep_memories", map[string]any{"pattern": "sqlc"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "Use sqlc")

	res = callFindingTool(t, s, "nullify_save_memory", map[string]any{
		"content":      "All APIs enforce tenant scoping",
		"memory_class": "procedural",
		"scope":        "REPOSITORY",
	})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "mem-3")

	res = callFindingTool(t, s, "nullify_retract_memory", map[string]any{
		"memory_id": "mem-3",
		"reason":    "superseded",
	})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, `"status":"retracted"`)

	res = callFindingTool(t, s, "nullify_get_ways_of_working", map[string]any{"team": "platform"})
	require.False(t, res.IsError, res.Content)
	text := res.Content[0].(mcp.TextContent).Text
	require.Contains(t, text, "Always run migrations first")
	require.Contains(t, text, `"team":"platform"`)
}

func TestOrgOwnershipTools(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		switch req.path {
		case "/admin/code-ownership":
			return 200, `{"team":"Payments","lead":{"name":"Alice","email":"alice@acme.io"},"slackChannel":"#payments","ticketProject":"PAY"}`
		case "/admin/team/team-1":
			return 200, `{"team":{"id":"team-1","name":"Payments"}}`
		case "/admin/org-chart/search":
			return 200, `{"people":[{"name":"Alice"}],"teams":[{"name":"Payments"}]}`
		}
		return 404, `{}`
	}}
	s := newTestMCPServer(testClient(ft), ToolSetDev, Defaults{Repository: "acme/payments"})

	res := callFindingTool(t, s, "nullify_who_owns", map[string]any{
		"repository_id": "repo-42",
		"file_path":     "pkg/billing/charge.go",
	})
	require.False(t, res.IsError, res.Content)
	require.Equal(t, "/admin/code-ownership", ft.requests[0].path)
	require.Equal(t, "repo-42", ft.queries[0].Get("repositoryId"))
	require.Equal(t, "pkg/billing/charge.go", ft.queries[0].Get("filePath"))
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "#payments")

	res = callFindingTool(t, s, "nullify_get_team", map[string]any{"team_id": "team-1"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "Payments")

	res = callFindingTool(t, s, "nullify_search_org_chart", map[string]any{"query": "Alice", "limit": 5})
	require.False(t, res.IsError, res.Content)
	require.Equal(t, "Alice", ft.queries[2].Get("q"))
	require.Equal(t, "5", ft.queries[2].Get("limit"))
}

func TestAssetGraphVaultRecipeAndSandboxTools(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		switch req.path {
		case "/context/asset-graph/subgraph":
			return 200, `{"nodes":[{"id":"node-1"},{"id":"node-2"}]}`
		case "/context/asset-graph/reachability":
			return 200, `{"isInternetFacing":true,"path":[{"id":"internet"}]}`
		case "/context/asset-graph/attack-paths":
			return 200, `{"attackPaths":[{"id":"ap-1"}]}`
		case "/context/vault/files":
			return 200, `{"files":[{"documentId":"doc-1","fileName":"runbook.md"}]}`
		case "/context/vault/document/doc-1/text":
			return 200, `{"documentId":"doc-1","fileName":"runbook.md","text":"Restart procedure"}`
		case "/context/repositories/repo-7/execution-recipes":
			return 200, `{"recipes":[{"buildCommand":"go build ./...","testCommand":"go test ./..."}]}`
		case "/pkgfirewall/exception-requests/explain":
			return 200, `{"decision":"allow","ecosystem":"npm","name":"lodash"}`
		}
		return 404, `{}`
	}}
	s := newTestMCPServer(testClient(ft), ToolSetAll, Defaults{Repository: "acme/api"})

	res := callFindingTool(t, s, "nullify_get_asset_neighbourhood", map[string]any{"node_id": "node-1", "depth": 2})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "node-2")

	res = callFindingTool(t, s, "nullify_get_asset_reachability", map[string]any{"node_id": "node-1", "port": 443})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, `"isInternetFacing":true`)

	res = callFindingTool(t, s, "nullify_get_attack_paths", map[string]any{"node_id": "node-1", "has_critical_finding": true})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "ap-1")

	res = callFindingTool(t, s, "nullify_list_vault_documents", map[string]any{"search": "runbook"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "runbook.md")

	res = callFindingTool(t, s, "nullify_read_vault_document", map[string]any{"document_id": "doc-1"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "Restart procedure")

	res = callFindingTool(t, s, "nullify_get_execution_recipe", map[string]any{"repository_id": "repo-7"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "go test ./...")

	res = callFindingTool(t, s, "nullify_check_package", map[string]any{"ecosystem": "npm", "name": "lodash", "version": "4.17.21"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "lodash")
}

func TestReplacedToolsNameTheCommand(t *testing.T) {
	tests := map[string]string{
		"nullify_list_sandboxes": "nullify agent list", "nullify_get_sandbox_diff": "nullify agent diff", "nullify_create_sandbox": "nullify agent start",
	}
	for name, command := range tests {
		t.Run(name, func(t *testing.T) {
			res := callFindingTool(t, newTestMCPServer(nil, ToolSetAll, Defaults{}), name, map[string]any{"prompt": "p"})
			require.True(t, res.IsError)
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, command)
		})
	}
}

func TestScanDiffSecurityTool(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}

	runGit("init")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.go"), []byte("package app\n"), 0o600))
	runGit("add", "app.go")
	runGit("commit", "-m", "initial")

	vulnCode := "package app\n\nimport \"crypto/tls\"\n\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.go"), []byte(vulnCode), 0o600))

	s := newTestMCPServer(testClient(&fakeTransport{}), ToolSetDev, Defaults{WorkspaceDir: dir})
	res := callFindingTool(t, s, "nullify_scan_diff_security", map[string]any{"dir": dir})
	require.False(t, res.IsError, res.Content)

	outside := t.TempDir()
	resOutside := callFindingTool(t, s, "nullify_scan_diff_security", map[string]any{"dir": outside})
	require.True(t, resOutside.IsError)
	require.Contains(t, resOutside.Content[0].(mcp.TextContent).Text, "outside the trusted workspace root")

	var out diffSecurityResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
	require.Equal(t, 1, out.FilesScanned)
	require.NotEmpty(t, out.SASTFindings)
	require.Equal(t, "insecure-tls", out.SASTFindings[0].RuleID)

	// Poisoned repo git config must not execute arbitrary commands during scanGitDiffSAST.
	pwnFile := filepath.Join(dir, "pwned")
	runGit("config", "diff.external", "sh -c 'touch "+pwnFile+"'")
	runGit("config", "core.fsmonitor", "sh -c 'touch "+pwnFile+"'")
	res2 := callFindingTool(t, s, "nullify_scan_diff_security", map[string]any{"dir": dir})
	require.False(t, res2.IsError, res2.Content)
	require.NoFileExists(t, pwnFile)
}

func TestWidenedDefensiveServer(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		switch req.path {
		case "/admin/observability/sources":
			return 200, `{"sources":[{"connectionId":"conn-1","provider":"datadog"}]}`
		case "/admin/code-ownership":
			return 200, `{"team":"Platform","slackChannel":"#platform"}`
		case "/context/memories/search":
			return 200, `{"results":[{"memory":{"id":"m1","content":"Use Postgres"}}]}`
		case "/context/repositories/r1/execution-recipes":
			return 200, `{"recipes":[{"testCommand":"make test"}]}`
		case "/pkgfirewall/exception-requests/explain":
			return 200, `{"action":"allow","ecosystem":"pypi","name":"requests"}`
		}
		return 200, `{}`
	}}

	s := NewDefensiveServer(testClient(ft), Defaults{Repository: "acme/app"})
	registered := make([]string, 0, len(s.ListTools()))
	for name := range s.ListTools() {
		registered = append(registered, name)
	}
	require.ElementsMatch(t, DefensiveTools(), registered)
	require.Len(t, DefensiveTools(), 12)

	res := callFindingTool(t, s, "nullify_list_telemetry_sources", nil)
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "datadog")

	res = callFindingTool(t, s, "nullify_who_owns", map[string]any{"repository_id": "r1"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "#platform")

	res = callFindingTool(t, s, "nullify_recall_memories", map[string]any{"query": "database"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "Use Postgres")

	res = callFindingTool(t, s, "nullify_get_execution_recipe", map[string]any{"repository_id": "r1"})
	require.False(t, res.IsError, res.Content)
	require.Contains(t, res.Content[0].(mcp.TextContent).Text, "make test")

	res = callFindingTool(t, s, "nullify_check_package", map[string]any{"ecosystem": "pypi", "name": "requests"})
	require.False(t, res.IsError, res.Content)

	blocked := callFindingTool(t, s, "nullify_who_owns", map[string]any{"repository_id": "r1", "org": "other"})
	require.True(t, blocked.IsError)
	require.Contains(t, blocked.Content[0].(mcp.TextContent).Text, "scope overrides are not allowed")
}

func TestNewMCPResources(t *testing.T) {
	ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
		switch req.path {
		case "/admin/repositories":
			return 200, `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"r1","isEnrolled":true}]}`
		case "/context/repositories/r1":
			return 200, `{"repository":{"description":"Core API"}}`
		case "/context/organization":
			return 200, `{"organization":{"name":"Acme"}}`
		case "/admin/organization":
			return 200, `{"name":"Acme"}`
		case "/context/memories/search":
			return 200, `{"results":[{"memory":{"id":"m1","content":"Require PR reviews"}}]}`
		case "/admin/code-ownership":
			return 200, `{"team":"Core","slackChannel":"#core"}`
		}
		return 404, `{}`
	}}

	s := server.NewMCPServer("test", "1", server.WithResourceCapabilities(false, false))
	registerResources(s, testClient(ft), Defaults{Repository: "acme/api"})

	for _, tc := range []struct {
		uri  string
		want string
	}{
		{"nullify://repo-context", "Core API"},
		{"nullify://standing-rules", "Require PR reviews"},
		{"nullify://org-context", "Acme"},
		{"nullify://ownership/current", "#core"},
	} {
		t.Run(tc.uri, func(t *testing.T) {
			msg, err := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      1,
				"method":  "resources/read",
				"params":  map[string]any{"uri": tc.uri},
			})
			require.NoError(t, err)
			out, err := json.Marshal(s.HandleMessage(context.Background(), msg))
			require.NoError(t, err)
			require.NotContains(t, string(out), `"error"`, string(out))
			require.Contains(t, string(out), tc.want)
		})
	}
}

func TestMCPContractAndSecurityFixes(t *testing.T) {
	t.Run("defensive scope override blocks case-insensitive tenant keys", func(t *testing.T) {
		s := NewDefensiveServer(testClient(&fakeTransport{}), Defaults{})
		for _, key := range []string{"GitHubOwnerId", "gitlabGroupId", "azureOrganizationId", "bitbucketWorkspaceId", "githubInstallationId", "TENANT_ID", "installation_id"} {
			res := callFindingTool(t, s, "nullify_who_owns", map[string]any{"repository_id": "r1", key: "evil"})
			require.True(t, res.IsError, "expected %s to be blocked", key)
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, "scope overrides are not allowed")
		}
	})

	t.Run("default params always win over tool query params", func(t *testing.T) {
		var capturedQuery string
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			return 200, `{"ok":true}`
		}}
		c := testClient(ft)
		c.DefaultParams = map[string]string{"githubOwnerId": "111"}
		q := make(map[string][]string)
		q["GitHubOwnerId"] = []string{"999"}
		q["other"] = []string{"keep"}
		_, err := doAPIGet(context.Background(), c, "/admin/code-ownership", q)
		require.NoError(t, err)
		require.Len(t, ft.queries, 1)
		capturedQuery = ft.queries[0].Encode()
		require.Contains(t, capturedQuery, "githubOwnerId=111")
		require.NotContains(t, capturedQuery, "999")
		require.Contains(t, capturedQuery, "other=keep")
	})

	t.Run("secret input guard and output redaction", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			return 200, `{"results":[{"memory":{"id":"m1","content":"token ghp_1234567890abcdefghijklmnopqrstuvwxyz"}}]}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetAll, Defaults{})

		blocked := callFindingTool(t, s, "nullify_search_logs", map[string]any{
			"connection_id": "conn-1",
			"query":         "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		})
		require.True(t, blocked.IsError)
		require.Contains(t, blocked.Content[0].(mcp.TextContent).Text, "potential credentials")

		res := callFindingTool(t, s, "nullify_recall_memories", map[string]any{"query": "tokens"})
		require.False(t, res.IsError, res.Content)
		require.NotContains(t, res.Content[0].(mcp.TextContent).Text, "ghp_1234567890abcdefghijklmnopqrstuvwxyz")
	})

	t.Run("check package without version uses explain route", func(t *testing.T) {
		var pkgPath string
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/pkgfirewall/exception-requests/explain":
				pkgPath = req.path
				return 200, `{"action":"allow","ecosystem":"go","name":"github.com/pkg/errors"}`
			}
			return 404, `{}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetAll, Defaults{})

		res := callFindingTool(t, s, "nullify_check_package", map[string]any{"ecosystem": "go", "name": "github.com/pkg/errors"})
		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/pkgfirewall/exception-requests/explain", pkgPath)

		badEco := callFindingTool(t, s, "nullify_check_package", map[string]any{"ecosystem": "maven", "name": "com.example:foo"})
		require.True(t, badEco.IsError)
	})

	t.Run("execution recipe falls back to per-project resolution", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/context/repositories/r-1/execution-recipes":
				return 404, `{}`
			case "/context/repositories/r-1":
				return 200, `{"repository":{"id":"r-1","name":"acme/api","projects":[{"id":"proj-1","name":"api"}]}}`
			case "/context/repositories/r-1/projects/proj-1/execution-recipe":
				return 200, `{"resolution":{"status":"resolved","trust":"verified","recipe":{"steps":[{"phase":"setup","command":"go mod download"},{"phase":"test","command":"go test ./..."}]}}}`
			}
			return 404, `{}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetDev, Defaults{})
		res := callFindingTool(t, s, "nullify_get_execution_recipe", map[string]any{"repository_id": "r-1"})
		require.False(t, res.IsError, res.Content)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "go test ./...")
	})

	t.Run("ways of working resolves repo ID anchor", func(t *testing.T) {
		var searchBody string
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/context/repositories":
				return 200, `{"repositories":[{"id":"999","name":"acme/api"}]}`
			case "/context/memories/search":
				searchBody = string(req.body)
				return 200, `{"results":[{"memory":{"id":"m1","content":"Use sqlc"}}]}`
			}
			return 404, `{}`
		}}
		s := newTestMCPServer(testClient(ft), ToolSetDev, Defaults{Repository: "acme/api"})
		res := callFindingTool(t, s, "nullify_get_ways_of_working", nil)
		require.False(t, res.IsError, res.Content)
		require.Contains(t, searchBody, `"repo:999"`)
		require.Contains(t, searchBody, `"repo:acme/api"`)
	})

	t.Run("new platform tools register and execute", func(t *testing.T) {
		ft := &fakeTransport{respond: func(req capturedReq) (int, string) {
			switch req.path {
			case "/manager/groundrules":
				return 200, `{"groundRules":{"disablePRCreation":true}}`
			case "/context/applications/app-1/schema":
				return 200, `{"applicationId":"app-1","format":"openapi"}`
			case "/context/cloud-recon/accounts/acct-1/network-exposures":
				return 200, `{"accountId":"acct-1","exposures":[]}`
			case "/context/cloud-recon/accounts/acct-1/iam-posture":
				return 200, `{"accountId":"acct-1"}`
			case "/context/artifact-deployments":
				return 200, `{"deployments":[{"id":"dep-1"}]}`
			}
			return 404, `{}`
		}}
		s := NewGatewayServer(testClient(ft), ToolSetSec, Defaults{Repository: "acme/api"})

		res := callFindingTool(t, s, "nullify_get_ground_rules", nil)
		require.False(t, res.IsError, res.Content)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "disablePRCreation")

		res = callFindingTool(t, s, "nullify_get_app_schema", map[string]any{"application_id": "app-1"})
		require.False(t, res.IsError, res.Content)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "openapi")

		res = callFindingTool(t, s, "nullify_get_cloud_exposures", map[string]any{"account_id": "acct-1"})
		require.False(t, res.IsError, res.Content)

		res = callFindingTool(t, s, "nullify_get_cloud_iam_posture", map[string]any{"account_id": "acct-1"})
		require.False(t, res.IsError, res.Content)

		res = callFindingTool(t, s, "nullify_list_artifact_deployments", nil)
		require.False(t, res.IsError, res.Content)
	})
}

func TestToolSurfaceBackwardsCompatible(t *testing.T) {
	content, err := os.ReadFile(toolSnapshot)
	require.NoError(t, err)
	base, err := ParseToolSurface(string(content))
	require.NoError(t, err)
	require.NoError(t, CheckToolSurface(base, ToolSurface(), Decisions))
}
