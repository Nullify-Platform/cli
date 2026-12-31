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
	t.Run("list security platforms returns status and redacts secrets", func(t *testing.T) {
		var gotPath, gotMethod string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"sources":[{"connectionId":"conn-cs","provider":"CrowdStrike","displayName":"Falcon Prod","connectionStatus":"connected","receiving":"receiving","reason":"leaked `+testSecret+`"}]}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_security_platforms", nil)

		require.False(t, res.IsError, res.Content)
		require.Equal(t, http.MethodGet, gotMethod)
		require.Equal(t, "/admin/security-platforms/status", gotPath)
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
			require.Contains(t, res.Content[0].(mcp.TextContent).Text, "/admin/security-platforms/status")
		}
	})

	t.Run("list security alerts encodes query params and filters status and query", func(t *testing.T) {
		var gotQuery url.Values
		var gotPath string
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"alerts":[
					{"id":"a-1","connectionId":"conn-cs","provider":"CrowdStrike","title":"Suspicious PowerShell on prod-web-01","severity":"high","status":"new","hostName":"prod-web-01","occurredAt":"2026-04-01T10:00:00Z"},
					{"id":"a-2","connectionId":"conn-cs","provider":"CrowdStrike","title":"Suspicious PowerShell on staging-02","severity":"high","status":"resolved","hostName":"staging-02","occurredAt":"2026-04-01T09:00:00Z"},
					{"id":"a-3","connectionId":"conn-cs","provider":"CrowdStrike","title":"Benign login on prod-db-01","severity":"high","status":"new","hostName":"prod-db-01","occurredAt":"2026-04-01T08:00:00Z"}
				],
				"nextCursor":"cur-2",
				"sources":[{"connectionId":"conn-cs","provider":"CrowdStrike","receiving":"receiving"}]
			}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{
			"connection_id": "conn-cs",
			"severity":      "HIGH",
			"status":        "new",
			"query":         "prod-web",
			"since":         "2026-04-01T00:00:00Z",
			"limit":         25,
			"cursor":        "cur-1",
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/admin/security-platforms/alerts", gotPath)
		require.Equal(t, "conn-cs", gotQuery.Get("connectionId"))
		require.Equal(t, "high", gotQuery.Get("severity"))
		require.Equal(t, "2026-04-01T00:00:00Z", gotQuery.Get("start"))
		require.Equal(t, "25", gotQuery.Get("limit"))
		require.Equal(t, "cur-1", gotQuery.Get("cursor"))
		require.Equal(t, "1001", gotQuery.Get("githubOwnerId"))

		var out struct {
			Alerts     []map[string]any `json:"alerts"`
			NextCursor string           `json:"nextCursor"`
			Sources    []map[string]any `json:"sources"`
		}
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Len(t, out.Alerts, 1)
		require.Equal(t, "a-1", out.Alerts[0]["id"])
		require.Equal(t, "cur-2", out.NextCursor)
		require.Len(t, out.Sources, 1)
	})

	t.Run("list security alerts validates inputs and handles 404", func(t *testing.T) {
		var called int
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			called++
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		})
		s := newTestMCPServer(c, ToolSetSec, Defaults{})

		res := callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"query": testSecret})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "potential credentials")

		res = callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"severity": "extreme"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "severity must be one of")

		res = callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"status": "closed"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "status must be one of")

		res = callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"since": "yesterday"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "RFC 3339")

		res = callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"limit": -5})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "limit must be at least 1")
		require.Equal(t, 0, called)

		res = callFindingTool(t, s, "nullify_list_security_alerts", map[string]any{"limit": 500})
		require.True(t, res.IsError)
		require.Equal(t, 1, called)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "unavailable on this server")
	})

	t.Run("lookup security host uses direct route when available", func(t *testing.T) {
		var gotPath string
		var gotQuery url.Values
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.Query()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"hosts":[{"hostId":"h-1","hostName":"prod-web-01","localIp":"10.0.1.15"}],"limited":false}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_lookup_security_host", map[string]any{
			"query":         "10.0.1.15",
			"connection_id": "conn-cs",
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/admin/security-platforms/hosts", gotPath)
		require.Equal(t, "10.0.1.15", gotQuery.Get("query"))
		require.Equal(t, "conn-cs", gotQuery.Get("connectionId"))
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "prod-web-01")
	})

	t.Run("lookup security host falls back to stored alerts when direct route returns 404", func(t *testing.T) {
		var paths []string
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			switch r.URL.Path {
			case "/admin/security-platforms/hosts":
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"message":"Not Found"}`)
			case "/admin/security-platforms/alerts":
				require.Equal(t, "200", r.URL.Query().Get("limit"))
				require.Equal(t, "conn-cs", r.URL.Query().Get("connectionId"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{
					"alerts":[
						{"id":"a-1","connectionId":"conn-cs","provider":"CrowdStrike","title":"Alert 1","hostId":"aid-1","hostName":"prod-web-01","occurredAt":"2026-04-01T10:00:00Z"},
						{"id":"a-2","connectionId":"conn-cs","provider":"CrowdStrike","title":"Alert 2","hostId":"aid-1","hostName":"prod-web-01","occurredAt":"2026-04-02T12:00:00Z"},
						{"id":"a-3","connectionId":"conn-cs","provider":"CrowdStrike","title":"Alert 3","hostId":"aid-2","hostName":"other-host","occurredAt":"2026-04-02T12:00:00Z"}
					],
					"sources":[{"connectionId":"conn-cs","provider":"CrowdStrike","receiving":"receiving"}]
				}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_lookup_security_host", map[string]any{
			"query":         "prod-web-01",
			"connection_id": "conn-cs",
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, []string{"/admin/security-platforms/hosts", "/admin/security-platforms/alerts"}, paths)

		var out hostLookupFallbackOutput
		require.NoError(t, json.Unmarshal([]byte(res.Content[0].(mcp.TextContent).Text), &out))
		require.Len(t, out.Hosts, 1)
		require.Equal(t, "aid-1", out.Hosts[0].HostID)
		require.Equal(t, 2, out.Hosts[0].AlertCount)
		require.Equal(t, "2026-04-02T12:00:00Z", out.Hosts[0].LatestAlertAt)
		require.Len(t, out.MatchingAlerts, 2)
		require.Contains(t, out.Note, "correlated from stored security-platform alerts")
	})

	t.Run("lookup security host validates query and reports 404 when server lacks security platforms", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "404 page not found\n")
		})
		s := newTestMCPServer(c, ToolSetSec, Defaults{})

		res := callFindingTool(t, s, "nullify_lookup_security_host", map[string]any{"query": "   "})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "query is required")

		res = callFindingTool(t, s, "nullify_lookup_security_host", map[string]any{"query": testSecret})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "potential credentials")

		res = callFindingTool(t, s, "nullify_lookup_security_host", map[string]any{"query": "prod-web-01"})
		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "unavailable on this server")
	})
}

func TestSearchKnowledgeTool(t *testing.T) {
	t.Run("searches indexed vault knowledge base by default", func(t *testing.T) {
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

	t.Run("caps limit at max and searches specific connection when connection_id is set", func(t *testing.T) {
		var gotPath string
		var gotBody map[string]any
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			body, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(body, &gotBody))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"documents":[{"documentId":"page-1","title":"Auth Architecture","url":"https://notion.so/page-1"}],"limited":false}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_search_knowledge", map[string]any{
			"query":         "oauth rotation",
			"connection_id": "conn/notion-1",
			"limit":         999,
		})

		require.False(t, res.IsError, res.Content)
		require.Equal(t, "/admin/knowledge/connections/conn/notion-1/search", gotPath)
		require.Equal(t, "oauth rotation", gotBody["query"])
		require.Equal(t, float64(maxKnowledgeSearchLimit), gotBody["limit"])
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "Auth Architecture")
	})

	t.Run("reports clean guidance when direct connection search route is missing", func(t *testing.T) {
		c := newHTTPTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		})

		s := newTestMCPServer(c, ToolSetSec, Defaults{})
		res := callFindingTool(t, s, "nullify_search_knowledge", map[string]any{
			"query":         "deployment policy",
			"connection_id": "conn-notion",
		})

		require.True(t, res.IsError)
		require.Contains(t, res.Content[0].(mcp.TextContent).Text, "omit connection_id")
	})

	t.Run("validates required query and rejects secrets", func(t *testing.T) {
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
	})
}

func TestExternalScannerFindingsTool(t *testing.T) {
	t.Run("explicit provider normalizes name and encodes filters", func(t *testing.T) {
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

	t.Run("omitted provider discovers connected scanner sources and filters client-side", func(t *testing.T) {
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

	t.Run("no connected scanners returns clean empty response", func(t *testing.T) {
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

	t.Run("validates inputs and handles 404 cleanly", func(t *testing.T) {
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
}

func TestIntegrationToolSetPlacement(t *testing.T) {
	secTools := newTestMCPServer(nil, ToolSetSec, Defaults{}).ListTools()
	allTools := newTestMCPServer(nil, ToolSetAll, Defaults{}).ListTools()
	devTools := newTestMCPServer(nil, ToolSetDev, Defaults{}).ListTools()
	defaultTools := newTestMCPServer(nil, ToolSetDefault, Defaults{}).ListTools()

	for _, name := range []string{
		"nullify_list_security_platforms",
		"nullify_list_security_alerts",
		"nullify_lookup_security_host",
		"nullify_search_knowledge",
		"nullify_list_external_scanner_findings",
	} {
		require.Contains(t, secTools, name)
		require.Contains(t, allTools, name)
		require.NotContains(t, defaultTools, name)
		a := secTools[name].Tool.Annotations
		require.NotNil(t, a.ReadOnlyHint)
		require.True(t, *a.ReadOnlyHint, "%s must be read-only", name)
	}

	require.Contains(t, devTools, "nullify_search_knowledge")
	require.NotContains(t, devTools, "nullify_list_security_alerts")
}
