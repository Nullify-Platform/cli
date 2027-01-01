package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func newHTTPTestClient(t *testing.T, handler http.HandlerFunc) *api.Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c := api.NewClient("acme.nullify.ai", "synthetic-test-token", map[string]string{"githubOwnerId": "1001"}, api.WithHTTPClient(srv.Client()))
	c.BaseURL = srv.URL
	return c
}

func TestSecurityPlatformTools(t *testing.T) {
	t.Run("list security platforms queries security_platform connections and redacts secrets", func(t *testing.T) {
		var gotPath, gotMethod string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"connections":[{"id":"conn-cs","providerId":"CrowdStrike","capability":"security_platform","status":"connected","lastError":"leaked `+testSecret+`"}]}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_security_platforms", nil)

		require.False(t, res.IsError, res.Content)
		require.Equal(t, http.MethodGet, gotMethod)
		require.Equal(t, "/admin/integrations/connections", gotPath)
		require.Equal(t, "security_platform", gotQuery.Get("capability"))
		require.Equal(t, "1001", gotQuery.Get("githubOwnerId"))
		text := res.Content[0].(mcp.TextContent).Text
		require.Contains(t, text, "CrowdStrike")
		require.Contains(t, text, "conn-cs")
		require.NotContains(t, text, testSecret)
	})

	t.Run("list security platforms reports 404 route missing cleanly", func(t *testing.T) {
		for _, body := range []string{"404 page not found\n", `{"message":"Not Found"}`} {
			c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, body)
			})
			s := newTestMCPServer(c, ToolSetSec, Defaults{})
			res := callFindingTool(t, s, "nullify_list_security_platforms", nil)

			require.True(t, res.IsError)
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, "unavailable on this server")
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, "/admin/integrations/connections")
		}
	})
}

func TestKnowledgeTools(t *testing.T) {
	t.Run("list knowledge sources queries knowledgebase connections", func(t *testing.T) {
		var gotPath, gotMethod string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"connections":[{"id":"conn-notion","providerId":"Notion","capability":"knowledgebase","status":"connected"},{"id":"conn-sp","providerId":"SharePoint","capability":"knowledgebase","status":"connected"}]}`)
		})

		s := newTestMCPServer(c, ToolSetDev, Defaults{})
		res := callFindingTool(t, s, "nullify_list_knowledge_sources", nil)

		require.False(t, res.IsError, res.Content)
		require.Equal(t, http.MethodGet, gotMethod)
		require.Equal(t, "/admin/integrations/connections", gotPath)
		require.Equal(t, "knowledgebase", gotQuery.Get("capability"))
		require.Equal(t, "1001", gotQuery.Get("githubOwnerId"))
		text := res.Content[0].(mcp.TextContent).Text
		require.Contains(t, text, "Notion")
		require.Contains(t, text, "SharePoint")
	})

	t.Run("search knowledge calls vault search with bounded limit and redacts secrets", func(t *testing.T) {
		var gotPath, gotMethod string
		var gotBody map[string]any
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(body, &gotBody))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"count":1,"results":[{"documentId":"doc-1","fileName":"incident-runbook.md","text":"Escalate to on-call; never share `+testSecret+`","score":0.92}]}`)
		})

		s := newTestMCPServer(c, ToolSetDev, Defaults{})
		res := callFindingTool(t, s, "nullify_search_knowledge", map[string]any{
			"query": "incident escalation runbook",
			"limit": 15,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, http.MethodPost, gotMethod)
		require.Equal(t, "/context/vault/search", gotPath)
		require.Equal(t, "incident escalation runbook", gotBody["query"])
		require.Equal(t, float64(15), gotBody["limit"])
		text := res.Content[0].(mcp.TextContent).Text
		require.Contains(t, text, "incident-runbook.md")
		require.NotContains(t, text, testSecret)
	})

	t.Run("search knowledge caps limit at max", func(t *testing.T) {
		var gotBody map[string]any
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(body, &gotBody))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"count":0,"results":[]}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_search_knowledge", map[string]any{
			"query": "oauth rotation",
			"limit": 999,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, float64(maxKnowledgeSearchLimit), gotBody["limit"])
	})

	t.Run("search knowledge validates required query, limit, and secrets", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("unexpected request")
		})
		s := newTestMCPServer(c, ToolSetDev, Defaults{})

		res := callFindingTool(t, s, "nullify_search_knowledge", map[string]any{"query": ""})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "query is required")

		res = callFindingTool(t, s, "nullify_search_knowledge", map[string]any{"query": testSecret})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "potential credentials")

		res = callFindingTool(t, s, "nullify_search_knowledge", map[string]any{"query": "runbook", "limit": -1})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "limit must be at least 1")
	})
}

func TestExternalScannerTools(t *testing.T) {
	t.Run("list findings with explicit provider normalizes name and encodes filters", func(t *testing.T) {
		var gotPath string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"entries":[
					{"id":"ext-1","review":"unreviewed","comparison":{"status":"candidate_gap","finding":{"id":"wiz-1","title":"OpenSSL RCE","severity":"CRITICAL","status":"OPEN","cves":["CVE-2024-1234"]}}}
				],
				"nextCursor":"ext-2",
				"runs":[{"id":"run-1","status":"completed","imported":12}]
			}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{
			"provider":     "wiz",
			"severity":     "CRITICAL,HIGH",
			"status":       "unreviewed",
			"comparison":   "candidate_gap",
			"search":       "CVE-2024-1234",
			"cursor":       "ext-0",
			"current_only": true,
			"limit":        10,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/admin/scanners/Wiz/findings", gotPath)
		require.Equal(t, []string{"CRITICAL", "HIGH"}, gotQuery["severity"])
		require.Equal(t, []string{"candidate_gap"}, gotQuery["comparison"])
		require.Equal(t, []string{"unreviewed"}, gotQuery["review"])
		require.Equal(t, "CVE-2024-1234", gotQuery.Get("cve"))
		require.Equal(t, "ext-0", gotQuery.Get("after"))
		require.Equal(t, "true", gotQuery.Get("current"))

		var out externalScannerFindingsOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Equal(t, []string{"Wiz"}, out.Providers)
		require.Len(t, out.Entries, 1)
		require.Equal(t, "ext-2", out.NextCursor)
		require.False(t, out.Truncated)
	})

	t.Run("list findings with omitted provider discovers connected scanner sources and filters client-side", func(t *testing.T) {
		var paths []string
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/admin/integrations/connections":
				require.Equal(t, "scanner_source", r.URL.Query().Get("capability"))
				_, _ = io.WriteString(w, `{"connections":[
					{"id":"c1","providerId":"Wiz","capability":"scanner_source","status":"connected"},
					{"id":"c2","providerId":"Snyk","capability":"scanner_source","status":"connected"},
					{"id":"c3","providerId":"Orca","capability":"scanner_source","status":"disconnected"}
				]}`)
			case "/admin/scanners/Snyk/findings":
				_, _ = io.WriteString(w, `{"entries":[
					{"id":"s-1","review":"unreviewed","comparison":{"status":"possible_match","finding":{"id":"sf-1","title":"lodash prototype pollution","status":"OPEN","package":"lodash"}}},
					{"id":"s-2","review":"unreviewed","comparison":{"status":"possible_match","finding":{"id":"sf-2","title":"lodash old issue","status":"RESOLVED","package":"lodash"}}}
				]}`)
			case "/admin/scanners/Wiz/findings":
				_, _ = io.WriteString(w, `{"entries":[
					{"id":"w-1","review":"unreviewed","comparison":{"status":"candidate_gap","finding":{"id":"wf-1","title":"lodash in container image","status":"OPEN","package":"lodash"}}},
					{"id":"w-2","review":"unreviewed","comparison":{"status":"candidate_gap","finding":{"id":"wf-2","title":"curl issue","status":"OPEN","package":"curl"}}}
				]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{
			"status": "OPEN",
			"search": "lodash",
			"limit":  1,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, []string{"/admin/integrations/connections", "/admin/scanners/Snyk/findings", "/admin/scanners/Wiz/findings"}, paths)

		var out externalScannerFindingsOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Equal(t, []string{"Snyk", "Wiz"}, out.Providers)
		require.Len(t, out.Entries, 1)
		require.True(t, out.Truncated)
	})

	t.Run("list findings with no connected scanners returns clean empty response", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"connections":[]}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_external_scanner_findings", nil)

		require.False(t, res.IsError, res.Content)
		var out externalScannerFindingsOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Empty(t, out.Providers)
		require.Empty(t, out.Entries)
		require.Contains(t, out.Note, "No external scanner connections")
	})

	t.Run("list findings validates inputs and handles 404 cleanly", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		})
		s := newTestMCPServer(c, ToolSetSec, Defaults{})

		res := callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{"search": testSecret})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "potential credentials")

		res = callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{"comparison": "bogus"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "comparison must be one of")

		res = callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{"cursor": "ext-1"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "cursor requires provider")

		res = callFindingTool(t, s, "nullify_list_external_scanner_findings", map[string]any{"provider": "Wiz"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "unavailable on this server")
	})

	t.Run("get counts with explicit provider encodes filters", func(t *testing.T) {
		var gotPath string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"total":7,"severity":{"CRITICAL":2,"HIGH":5},"comparison":{"candidate_gap":3,"possible_match":4},"review":{"unreviewed":7}}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_get_external_scanner_counts", map[string]any{
			"provider":     "snyk",
			"severity":     "CRITICAL,HIGH",
			"status":       "unreviewed",
			"comparison":   "candidate_gap,possible_match",
			"cve":          "CVE-2024-5678",
			"current_only": true,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/admin/scanners/Snyk/findings/counts", gotPath)
		require.Equal(t, []string{"CRITICAL", "HIGH"}, gotQuery["severity"])
		require.Equal(t, []string{"unreviewed"}, gotQuery["review"])
		require.Equal(t, []string{"candidate_gap", "possible_match"}, gotQuery["comparison"])
		require.Equal(t, "CVE-2024-5678", gotQuery.Get("cve"))
		require.Equal(t, "true", gotQuery.Get("current"))

		var out externalScannerCountsOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Equal(t, []string{"Snyk"}, out.Providers)
		require.Equal(t, int64(7), out.Total)
		require.Equal(t, int64(2), out.Severity["CRITICAL"])
		require.Equal(t, int64(3), out.Comparison["candidate_gap"])
	})

	t.Run("get counts aggregates across connected scanner providers", func(t *testing.T) {
		var paths []string
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/admin/integrations/connections":
				require.Equal(t, "scanner_source", r.URL.Query().Get("capability"))
				_, _ = io.WriteString(w, `{"connections":[
					{"id":"c1","providerId":"Wiz","capability":"scanner_source","status":"connected"},
					{"id":"c2","providerId":"Orca","capability":"scanner_source","status":"connected"}
				]}`)
			case "/admin/scanners/Orca/findings/counts":
				_, _ = io.WriteString(w, `{"total":4,"severity":{"HIGH":4},"comparison":{"candidate_gap":1,"possible_match":3},"review":{"unreviewed":4}}`)
			case "/admin/scanners/Wiz/findings/counts":
				_, _ = io.WriteString(w, `{"total":6,"severity":{"CRITICAL":2,"HIGH":4},"comparison":{"candidate_gap":2,"possible_match":4},"review":{"unreviewed":5,"confirmed_gap":1}}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_get_external_scanner_counts", nil)

		require.False(t, res.IsError, res.Content)
		require.Equal(t, []string{"/admin/integrations/connections", "/admin/scanners/Orca/findings/counts", "/admin/scanners/Wiz/findings/counts"}, paths)

		var out externalScannerCountsOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Equal(t, []string{"Orca", "Wiz"}, out.Providers)
		require.Equal(t, int64(10), out.Total)
		require.Equal(t, int64(2), out.Severity["CRITICAL"])
		require.Equal(t, int64(8), out.Severity["HIGH"])
		require.Equal(t, int64(3), out.Comparison["candidate_gap"])
		require.Equal(t, int64(9), out.Review["unreviewed"])
		require.Contains(t, out.ByProvider, "Orca")
		require.Contains(t, out.ByProvider, "Wiz")
	})

	t.Run("get counts validates inputs and handles 404 cleanly", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		})
		s := newTestMCPServer(c, ToolSetSec, Defaults{})

		res := callFindingTool(t, s, "nullify_get_external_scanner_counts", map[string]any{"cve": testSecret})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "potential credentials")

		res = callFindingTool(t, s, "nullify_get_external_scanner_counts", map[string]any{"status": "bogus"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "status must be one of")

		res = callFindingTool(t, s, "nullify_get_external_scanner_counts", map[string]any{"provider": "Wiz"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "unavailable on this server")
	})
}

func TestIntegrationToolSetPlacement(t *testing.T) {
	secTools := newTestMCPServer(nil, ToolSetSec, Defaults{}).ListTools()
	allTools := newTestMCPServer(nil, ToolSetAll, Defaults{}).ListTools()
	devTools := newTestMCPServer(nil, ToolSetDev, Defaults{}).ListTools()
	defaultTools := newTestMCPServer(nil, ToolSetDefault, Defaults{}).ListTools()

	for _, name := range []string{
		"nullify_list_security_platforms",
		"nullify_list_knowledge_sources",
		"nullify_search_knowledge",
		"nullify_list_external_scanner_findings",
		"nullify_get_external_scanner_counts",
	} {
		require.Contains(t, secTools, name)
		require.Contains(t, allTools, name)
		require.NotContains(t, defaultTools, name)
		a := secTools[name].Tool.Annotations
		require.NotNil(t, a.ReadOnlyHint)
		require.True(t, *a.ReadOnlyHint, "%s must be read-only", name)
	}

	require.Contains(t, devTools, "nullify_list_knowledge_sources")
	require.Contains(t, devTools, "nullify_search_knowledge")
	require.NotContains(t, devTools, "nullify_list_security_platforms")
	require.NotContains(t, devTools, "nullify_get_external_scanner_counts")
}
