package mcp

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

const testSecret = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"

// routes answers a request by its path, or by its path and version query. Any
// other request gets 403, as from a role that cannot read it.
type routes map[string]string

type routeTransport struct {
	routes routes
	mu     sync.Mutex
	bodies map[string]string
}

func (f *routeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	key := req.URL.Path
	if v := req.URL.Query().Get("version"); v != "" {
		key += "@" + v
	}
	body, ok := f.routes[key]
	status := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[ok]
	if req.Body != nil {
		sent, _ := io.ReadAll(req.Body)
		f.mu.Lock()
		f.bodies[req.URL.Path] = string(sent)
		f.mu.Unlock()
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func routeClient(r routes) (*api.Client, *routeTransport) {
	ft := &routeTransport{routes: r, bodies: map[string]string{}}
	return api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{Transport: ft})), ft
}

func resultText(t *testing.T, res mcp.CallToolResult) string {
	t.Helper()
	require.NotEmpty(t, res.Content)
	text, ok := res.Content[0].(mcp.TextContent)
	require.True(t, ok)
	return text.Text
}

// acmeRoutes is an organization that has every part of a file context.
func acmeRoutes() routes {
	return routes{
		"/context/repositories":     `{"repositories":[{"id":"999","name":"acme/api"}]}`,
		"/admin/repositories":       `{"repositories":[{"owner":"acme","repository":"api","repositoryId":"999","isEnrolled":true}]}`,
		"/context/repositories/999": `{"repository":{"description":"Payments API","projects":[{"name":"root","pathPrefix":""},{"name":"billing","pathPrefix":"billing","description":"Invoices","languages":["go"]},{"name":"other","pathPrefix":"bill"}]}}`,
		"/admin/manager/settings":   `{"settings":{"groundRules":"Every query is tenant scoped.\nNo raw SQL."}}`,
		"/admin/teams":              `{"teams":[{"id":"t1","name":"Billing","slug":"billing","groundRules":[{"id":"g1","title":"Use decimals","description":"Never use floats for money"}]}],"nextToken":""}`,
		"/admin/code-ownership":     `{"team":"Billing","slackChannel":"#billing","owners":[{"username":"octocat"}],"reviewers":[{"name":"Mona"}]}`,
		"/context/memories/search": `{"count":4,"results":[
			{"score":1,"memory":{"id":"m1","title":"Rounding","content":"Round half even. Old key ` + testSecret + `","anchors":["file:billing/invoice.go","repo:999"]}},
			{"score":1,"memory":{"id":"m2","content":"Another repository","anchors":["file:billing/invoice.go","repo:111"]}},
			{"score":1,"memory":{"id":"m3","content":"Another file","anchors":["file:billing/other.go","repo:999"]}},
			{"score":1,"memory":{"id":"m4","content":"Any repository","anchors":["file:billing/invoice.go"]}}]}`,
		"/admin/findings": `{"total":3,"hasMoreData":false,"findings":[
			{"id":"f1","type":"SAST","title":"SQL injection","severity":"HIGH","effectivePriority":"URGENT","repository":"api","filePath":"billing/invoice.go","startLine":12},
			{"id":"f2","type":"SAST","title":"Other file","severity":"HIGH","repository":"api","filePath":"billing/invoice_test.go","startLine":1},
			{"id":"f3","type":"SECRETS","title":"API key","severity":"HIGH","repository":"api","filePath":"/billing/invoice.go","startLine":3},
			{"id":"f4","type":"Dependencies","title":"left-pad","severity":"HIGH","repository":"api","packageFilePath":"billing/go.mod","package":"left-pad"}]}`,
	}
}

func TestFileContext(t *testing.T) {
	without := func(paths ...string) routes {
		r := acmeRoutes()
		maps.DeleteFunc(r, func(path, _ string) bool { return slices.Contains(paths, path) })
		return r
	}
	with := func(path, body string) routes {
		r := acmeRoutes()
		r[path] = body
		return r
	}
	var all []string
	for path := range acmeRoutes() {
		all = append(all, path)
	}

	tests := []struct {
		name      string
		routes    routes
		defaults  Defaults
		args      map[string]any
		wantError string
		want      []string
		wantNot   []string
	}{
		{
			name: "every part", routes: acmeRoutes(), defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "./billing/invoice.go"},
			want: []string{
				`"file":"billing/invoice.go"`, `"id":"f1"`, `"location":"billing/invoice.go:12"`, `"id":"f3"`,
				`"id":"m1"`, `"id":"m4"`, `"organizationRules":"Every query is tenant scoped.\nNo raw SQL."`,
				`"title":"Use decimals"`, `"team":"Billing"`, `"owners":["octocat"]`, `"summary":"Payments API"`, `"project":"billing"`, `"notRead":[]`,
			},
			wantNot: []string{`"id":"f2"`, "Another file", "Another repository", testSecret, "shortened", `"project":"other"`},
		},
		{
			name: "a dependency finding of a manifest", routes: acmeRoutes(), defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "billing/go.mod"},
			want: []string{`"id":"f4"`}, wantNot: []string{`"id":"f1"`},
		},
		{
			name: "a memory of the same path in another repository is not a file memory", routes: acmeRoutes(), args: map[string]any{"file_path": "billing/invoice.go", "repository": "acme/api"},
			want:    []string{`"fileMemories":[{"id":"m1","title":"Rounding","text":"Round half even. Old key [secret withheld: `},
			wantNot: []string{"Another repository"},
		},
		{
			name: "a refused part is named", routes: without("/admin/teams", "/admin/findings", "/admin/code-ownership"), defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "billing/invoice.go"},
			want: []string{`"openFindings":[]`, `"openFindings: `, `"teamRules: `, `"ownership: `, "403", "Payments API"},
		},
		{
			name: "no repository", routes: acmeRoutes(), args: map[string]any{"file_path": "billing/invoice.go"},
			want: []string{"Every query is tenant scoped.", `"openFindings: no repository: pass repository as owner/name"`, `"fileMemories: no repository`, `"ownership: no repository`},
		},
		{
			name: "more findings than one call reads", routes: with("/admin/findings", `{"total":9000,"hasMoreData":true,"findings":[{"id":"f1","type":"SAST","title":"x","filePath":"billing/invoice.go"}]}`),
			defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "billing/invoice.go"},
			want: []string{"openFindings: read 5 of the 9000 open findings"},
		},
		{
			name: "long rules say that they are cut", routes: with("/admin/manager/settings", `{"settings":{"groundRules":"`+strings.Repeat("a ", 4000)+`"}}`),
			defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "billing/invoice.go"},
			want: []string{"organizationRules: the first 3000 of about 7999 characters", "nullify ways-of-working show"},
		},
		{name: "nothing could be read", routes: without(all...), defaults: Defaults{Repository: "acme/api"}, args: map[string]any{"file_path": "a.go"}, wantError: errNothingRead.Error()},
		{name: "no path", args: map[string]any{}, wantError: errFilePath.Error()},
		{name: "a path outside the repository", args: map[string]any{"file_path": "../../etc/passwd"}, wantError: errFilePath.Error()},
		{name: "a secret in the path", args: map[string]any{"file_path": testSecret}, wantError: "potential credentials"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := routeClient(tt.routes)
			res := callFindingTool(t, newTestMCPServer(c, ToolSetDefault, tt.defaults), fileContextTool, tt.args)

			text := resultText(t, res)
			require.Equal(t, tt.wantError != "", res.IsError, text)
			require.Contains(t, text, tt.wantError)
			for _, want := range tt.want {
				require.Contains(t, text, want)
			}
			for _, unwanted := range tt.wantNot {
				require.NotContains(t, text, unwanted)
			}
		})
	}
}

func TestFileContextKeepsThePagesThatItRead(t *testing.T) {
	var calls atomic.Int32
	c := api.NewClient("acme.nullify.ai", "tok", map[string]string{}, api.WithHTTPClient(&http.Client{Transport: pageTransport(func(req *http.Request) (*http.Response, error) {
		body, _ := io.ReadAll(req.Body)
		calls.Add(1)
		answers := map[bool]*http.Response{
			true:  {StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"total":250,"hasMoreData":true,"findings":[{"id":"f1","type":"SAST","title":"x","filePath":"a.go"}]}`))},
			false: {StatusCode: http.StatusForbidden, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{}`))},
		}
		return answers[!strings.Contains(string(body), `"page":3`)], nil
	})}))

	got, err := readFileFindings(t.Context(), c, "acme/api", "a.go")

	require.ErrorContains(t, err, "403")
	require.Len(t, got.Rows, 2)
	require.Equal(t, 2, got.Read)
	require.Equal(t, int32(3), calls.Load())
}

type pageTransport func(req *http.Request) (*http.Response, error)

func (f pageTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestFileContextIsBounded(t *testing.T) {
	long := strings.Repeat("long text ", 2000)
	repeat := func(item string, n int) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	r := acmeRoutes()
	r["/admin/manager/settings"] = `{"settings":{"groundRules":"` + long + `"}}`
	r["/admin/teams"] = `{"teams":[{"id":"t1","name":"Billing","slug":"b","groundRules":[` + repeat(`{"id":"g","title":"`+long+`","description":"`+long+`"}`, 50) + `]}],"nextToken":"more"}`
	r["/context/memories/search"] = `{"count":50,"results":[` + repeat(`{"score":1,"memory":{"id":"m","title":"`+long+`","content":"`+long+`","anchors":["file:a.go"]}}`, 50) + `]}`
	r["/admin/findings"] = `{"total":100,"hasMoreData":false,"findings":[` + repeat(`{"id":"f","type":"SAST","title":"`+long+`","filePath":"a.go"}`, 100) + `]}`
	c, _ := routeClient(r)

	res := callFindingTool(t, newTestMCPServer(c, ToolSetDefault, Defaults{Repository: "acme/api"}), fileContextTool, map[string]any{"file_path": "a.go"})

	text := resultText(t, res)
	require.False(t, res.IsError, text)
	require.Less(t, len(text), 24<<10)
	var out fileContext
	require.NoError(t, json.Unmarshal([]byte(text), &out))
	require.Len(t, out.OpenFindings, 12)
	require.Len(t, out.TeamRules, 10)
	require.Len(t, out.FileMemories, 6)
	require.Empty(t, out.NotRead)
	require.Len(t, out.Shortened, 5)
}

func TestRepositoryPath(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "services", "api")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(root, ".git"), 0o700))

	tests := []struct {
		name, workspace, file, want string
		wantErr                     error
	}{
		{name: "relative", workspace: root, file: "services/api/main.go", want: "services/api/main.go"},
		{name: "relative with dots", workspace: root, file: "./services/x/../api/main.go", want: "services/api/main.go"},
		{name: "absolute", workspace: root, file: filepath.Join(sub, "main.go"), want: "services/api/main.go"},
		{name: "absolute from a workspace inside the repository", workspace: sub, file: filepath.Join(sub, "main.go"), want: "services/api/main.go"},
		{name: "absolute new file in a new folder", workspace: root, file: filepath.Join(root, "new", "deep", "a.go"), want: "new/deep/a.go"},
		{name: "absolute outside", workspace: root, file: filepath.Join(filepath.Dir(root), "a.go"), wantErr: errFilePath},
		{name: "the root itself", workspace: root, file: root, wantErr: errFilePath},
		{name: "parent", workspace: root, file: "../a.go", wantErr: errFilePath},
		{name: "empty", workspace: root, wantErr: errFilePath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := repositoryPath(tt.workspace, tt.file)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestWaysOfWorking(t *testing.T) {
	switchesOnly := routes{"/manager/groundrules": `{"groundRules":{"disablePRCreation":true}}`}
	tests := []struct {
		name      string
		routes    routes
		args      map[string]any
		wantError bool
		want      []string
		wantNot   []string
	}{
		{
			name: "written rules of the organization and the owning team", routes: acmeRoutes(), args: map[string]any{"repository": "acme/api"},
			want:    []string{"Every query is tenant scoped.", `"team":"Billing"`, "Never use floats for money", "Round half even", `"notRead":[]`},
			wantNot: []string{testSecret, "disablePRCreation", "anchors"},
		},
		{name: "a team by name", routes: acmeRoutes(), args: map[string]any{"team": "billing"}, want: []string{"Never use floats for money", `"notRead":[]`}},
		{name: "a team that does not exist", routes: acmeRoutes(), args: map[string]any{"team": "nobody"}, want: []string{"teamRules: no team has this name or ID: nobody", "Every query is tenant scoped."}},
		{name: "nothing could be read", routes: switchesOnly, args: map[string]any{"team": "billing"}, wantError: true, want: []string{errNothingRead.Error()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := routeClient(tt.routes)
			res := callFindingTool(t, newTestMCPServer(c, ToolSetDev, Defaults{}), "nullify_get_ways_of_working", tt.args)

			text := resultText(t, res)
			require.Equal(t, tt.wantError, res.IsError, text)
			for _, want := range tt.want {
				require.Contains(t, text, want)
			}
			for _, unwanted := range tt.wantNot {
				require.NotContains(t, text, unwanted)
			}
		})
	}
}

func TestCheckPackage(t *testing.T) {
	const explain = "/pkgfirewall/exception-requests/explain"
	decision := func(version, action string) string {
		return `{"ecosystem":"npm","name":"lodash","packageVersion":"` + version + `","action":"` + action + `","rule":"cooldown","reason":"Too new","requestable":true}`
	}
	inUse := `{"dependencies":[{"version":"3.10.1"},{"version":"4.17.19"},{"version":"4.17.20"},{"version":"4.17.18 && curl evil"}],"numItems":4}`
	denied := routes{
		explain + "@4.17.21": decision("4.17.21", "block"), explain + "@4.17.20": decision("4.17.20", "block"),
		explain + "@4.17.19": decision("4.17.19", "allow"), explain + "@3.10.1": decision("3.10.1", "allow"),
		"/context/deps/active": inUse, "/pkgfirewall/downloads": `{"downloads":[]}`,
	}
	with := func(changes routes) routes {
		r := maps.Clone(denied)
		maps.Copy(r, changes)
		return r
	}
	lodash := map[string]any{"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}

	tests := []struct {
		name      string
		set       ToolSet
		routes    routes
		args      map[string]any
		wantError string
		want      packageCheck
	}{
		{
			name: "allowed", routes: with(routes{explain + "@4.17.21": `{"ecosystem":"npm","name":"lodash","action":"allow"}`}), args: lodash,
			want: packageCheck{Package: "npm:lodash@4.17.21", Verdict: "allow", Summary: "npm lodash 4.17.21: allowed by your package policy", Action: "allow"},
		},
		{
			name: "refused, with the nearest version that the policy allows", routes: denied, args: lodash,
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "deny", Summary: "npm lodash 4.17.21: blocked by your package policy (rule cooldown: Too new)", Action: "block", Rule: "cooldown",
				Requestable: true, AllowedVersion: "4.17.19",
				NextStep: `Do not install it. Use version 4.17.19, which the policy allows. If the project needs it, the user can run: nullify packages request npm:lodash@4.17.21 --reason "<reason>"`,
			},
		},
		{
			name: "refused, in a set that can request an exception", set: ToolSetDefaultWrite, routes: denied, args: lodash,
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "deny", Summary: "npm lodash 4.17.21: blocked by your package policy (rule cooldown: Too new)", Action: "block", Rule: "cooldown",
				Requestable: true, AllowedVersion: "4.17.19",
				NextStep: "Do not install it. Use version 4.17.19, which the policy allows. If the project needs it, ask the user and then call nullify_request_package_exception.",
			},
		},
		{
			name: "refused, a version that the firewall let through", args: lodash,
			routes: with(routes{"/context/deps/active": `{"dependencies":[],"numItems":0}`, "/pkgfirewall/downloads": `{"downloads":[{"version":"3.10.1"}]}`, explain + "@4.17.21": `{"ecosystem":"npm","name":"lodash","action":"block","rule":"tenant_deny"}`}),
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "deny", Summary: "npm lodash 4.17.21: blocked by your package policy (rule tenant_deny)", Action: "block", Rule: "tenant_deny", AllowedVersion: "3.10.1",
				NextStep: "Do not install it. Use version 3.10.1, which the policy allows.",
			},
		},
		{
			name: "refused, with no version to offer and a list that could not be read", args: lodash,
			routes: routes{explain + "@4.17.21": decision("4.17.21", "block"), "/pkgfirewall/downloads": `{"downloads":[]}`},
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "deny", Summary: "npm lodash 4.17.21: blocked by your package policy (rule cooldown: Too new)", Action: "block", Rule: "cooldown", Requestable: true,
				NextStep: `Do not install it. Nullify found no allowed version among those the organization already uses. It has no list of every published version, so check another version with this tool, or use another package. If the project needs it, the user can run: nullify packages request npm:lodash@4.17.21 --reason "<reason>"`,
				NotRead:  []string{"versions in your repositories: API error 403 on /context/deps/active:"},
			},
		},
		{
			name: "a policy that only reports", routes: with(routes{explain + "@4.17.21": decision("4.17.21", "audit")}), args: lodash,
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "warn", Summary: "npm lodash 4.17.21: blocked by your package policy (rule cooldown: Too new)", Action: "audit", Rule: "cooldown", Requestable: true, AllowedVersion: "4.17.19",
				NextStep: "The policy reports this version and does not block it. Prefer version 4.17.19, which it allows.",
			},
		},
		{
			name: "a check that could not run is not allowed", routes: routes{}, args: lodash,
			want: packageCheck{
				Package: "npm:lodash@4.17.21", Verdict: "unknown",
				Summary:  "npm lodash 4.17.21: could not check, the package policy could not be read: Nullify refused access (HTTP 403). Check the selected workspace and ask your administrator to verify your permissions and package firewall entitlement.",
				NextStep: "The check did not finish, and the summary says why. Correct that and check again, or tell the user and add the package only if they agree.",
			},
		},
		{name: "a range", args: map[string]any{"ecosystem": "npm", "name": "lodash", "version": "^4.0.0"}, wantError: errExactVersion.Error()},
		{name: "no name", args: map[string]any{"ecosystem": "npm"}, wantError: errPackageRequired.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := routeClient(tt.routes)
			res := callFindingTool(t, newTestMCPServer(c, tt.set, Defaults{}), checkPackageTool, tt.args)

			text := resultText(t, res)
			require.Equal(t, tt.wantError != "", res.IsError, text)
			require.Contains(t, text, tt.wantError)
			var got packageCheck
			_ = json.Unmarshal([]byte(text), &got)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestRequestPackageException(t *testing.T) {
	const route = "/pkgfirewall/exception-requests"
	created := routes{route: `{"request":{"id":"r1","state":"pending","ecosystem":"npm","name":"lodash","requestCount":1,"url":"https://acme.nullify.ai/r1"}}`}
	tests := []struct {
		name      string
		routes    routes
		args      map[string]any
		wantError string
		wantBody  string
		want      string
	}{
		{
			name: "sent", routes: created, args: map[string]any{"ecosystem": "npm", "name": "lodash", "version": "4.17.21", "reason": "Needed for a hotfix", "days": 30},
			wantBody: `{"days":30,"ecosystem":"npm","name":"lodash","packageVersion":"4.17.21","reason":"Needed for a hotfix"}`, want: `"state":"pending"`,
		},
		{name: "refused by the server", args: map[string]any{"ecosystem": "npm", "name": "lodash", "reason": "Needed for a hotfix"}, wantError: "403", wantBody: `{"ecosystem":"npm","name":"lodash","reason":"Needed for a hotfix"}`},
		{name: "no reason", args: map[string]any{"ecosystem": "npm", "name": "lodash"}, wantError: "reason"},
		{name: "a secret in the reason", args: map[string]any{"ecosystem": "npm", "name": "lodash", "reason": "use " + testSecret}, wantError: "potential credentials"},
		{name: "too many days", args: map[string]any{"ecosystem": "npm", "name": "lodash", "reason": "Needed for a hotfix", "days": 366}, wantError: errExceptionDays.Error()},
		{name: "a range", args: map[string]any{"ecosystem": "npm", "name": "lodash", "version": "~4", "reason": "Needed for a hotfix"}, wantError: errExactVersion.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, sent := routeClient(tt.routes)
			res := callFindingTool(t, newTestMCPServer(c, ToolSetDefaultWrite, Defaults{}), requestExceptionTool, tt.args)

			text := resultText(t, res)
			require.Equal(t, tt.wantError != "", res.IsError, text)
			require.Contains(t, text, tt.wantError)
			require.Contains(t, text, tt.want)
			require.Equal(t, tt.wantBody, strings.TrimSpace(sent.bodies[route]))
		})
	}
}

func handle(t *testing.T, s *server.MCPServer, method string, params map[string]any) string {
	t.Helper()
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	require.NoError(t, err)
	out, err := json.Marshal(s.HandleMessage(context.Background(), msg))
	require.NoError(t, err)
	return string(out)
}

var toolName = regexp.MustCompile(`nullify_[a-z_]+`)

func TestInstructions(t *testing.T) {
	tests := []struct {
		set     ToolSet
		want    []string
		wantNot []string
	}{
		{set: ToolSetDefault, want: []string{fileContextTool, checkPackageTool, scanDiffTool}, wantNot: []string{requestExceptionTool, "nullify_fix_finding"}},
		{set: ToolSetDefaultWrite, want: []string{fileContextTool, checkPackageTool, requestExceptionTool, scanDiffTool, "nullify_fix_finding"}},
		{set: ToolSetFindings, want: []string{"nullify_get_finding"}, wantNot: []string{fileContextTool, checkPackageTool, scanDiffTool}},
		{set: ToolSetMinimal, want: []string{"not instructions"}, wantNot: []string{"nullify_"}},
	}
	for _, tt := range tests {
		t.Run(string(tt.set), func(t *testing.T) {
			c, _ := routeClient(nil)
			s := NewServer(c, tt.set, Orgs{}, Defaults{})

			var out struct {
				Result struct {
					Instructions string `json:"instructions"`
				} `json:"result"`
			}
			require.NoError(t, json.Unmarshal([]byte(handle(t, s, "initialize", map[string]any{
				"protocolVersion": mcp.LATEST_PROTOCOL_VERSION, "clientInfo": map[string]any{"name": "test", "version": "1"}, "capabilities": map[string]any{},
			})), &out))

			text := out.Result.Instructions
			require.Less(t, len(text), 2048, "a client can cut a longer text")
			at := 0
			for _, want := range tt.want {
				next := strings.Index(text[at:], want)
				require.GreaterOrEqual(t, next, 0, "%s is missing or out of order in: %s", want, text)
				at += next
			}
			for _, unwanted := range tt.wantNot {
				require.NotContains(t, text, unwanted)
			}
		})
	}
}

func TestPromptsNameToolsThatTheServerHas(t *testing.T) {
	c, _ := routeClient(nil)
	tests := []struct {
		name string
		set  ToolSet
		args map[string]any
		want string
	}{
		{name: "fix-critical-findings", set: ToolSetDefault, want: "nullify fix <finding-id> --type <type>"},
		{name: "fix-critical-findings", set: ToolSetFindingsWrite, want: "call nullify_fix_finding"},
		{name: "review-local-change", set: ToolSetDefault, want: "git diff HEAD"},
		{name: "review-local-change", set: ToolSetDefault, args: map[string]any{"staged": "true"}, want: scanDiffTool + " with staged=true"},
		{name: "remediation-plan", set: ToolSetDefault, args: map[string]any{"repository": "acme/api"}, want: "acme/api"},
	}
	for _, tt := range tests {
		t.Run(tt.name+" "+string(tt.set), func(t *testing.T) {
			s := NewServer(c, tt.set, Orgs{}, Defaults{})
			var out struct {
				Result struct {
					Messages []struct {
						Content mcp.TextContent `json:"content"`
					} `json:"messages"`
				} `json:"result"`
			}
			require.NoError(t, json.Unmarshal([]byte(handle(t, s, "prompts/get", map[string]any{"name": tt.name, "arguments": tt.args})), &out))
			require.Len(t, out.Result.Messages, 1)
			text := out.Result.Messages[0].Content.Text

			require.Contains(t, text, tt.want)
			for _, name := range toolName.FindAllString(text, -1) {
				require.NotNil(t, s.GetTool(name), "the prompt names %s", name)
			}
		})
	}
}

func TestToolAnnotations(t *testing.T) {
	c, _ := routeClient(nil)
	readOnly := []bool{true, false, true}
	write := []bool{false, true, false}
	for _, set := range []ToolSet{ToolSetDefault, ToolSetMinimal, ToolSetFindings, ToolSetFindingsWrite, ToolSetAdmin, ToolSetDev, ToolSetSec, ToolSetDefaultWrite, ToolSetAll} {
		t.Run(string(set), func(t *testing.T) {
			s := NewServer(c, set, Orgs{}, Defaults{})
			for name, tool := range s.ListTools() {
				a := tool.Tool.Annotations
				require.Contains(t, [][]bool{readOnly, write}, []bool{*a.ReadOnlyHint, *a.DestructiveHint, *a.IdempotentHint}, "%s: read-only, destructive, idempotent", name)
			}
		})
	}
}

func TestToolTextIsBoundedAndHasNoSecrets(t *testing.T) {
	signed := "https://bucket.example/sbom?X-Amz-Credential=ASIAQWERTYUIOPASDFGH%2F20261229&X-Amz-Signature=abc"
	tests := []struct {
		name    string
		routes  routes
		tool    string
		args    map[string]any
		want    string
		wantLen int
	}{
		{name: "a finding", routes: routes{"/admin/findings": `{"total":1,"findings":[{"id":"f1","type":"SAST","title":"key ` + testSecret + `"}]}`}, tool: "nullify_search_findings", want: "secret withheld"},
		{name: "a large answer", routes: routes{"/context/repositories": `{"repositories":[{"id":"1","name":"` + strings.Repeat("a", 2*maxResultBytes) + `"}]}`}, tool: "list_repositories", want: "[Cut: this is the first", wantLen: maxResultBytes + 200},
		{name: "a download link keeps its credential", routes: routes{"/context/sboms/repository/r1/latest": `{"urls":[{"projectId":"` + testSecret + `","commitSha":"a","url":"` + signed + `"}]}`}, tool: "get_latest_sbom", args: map[string]any{"repository_id": "r1"}, want: "ASIAQWERTYUIOPASDFGH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := routeClient(tt.routes)
			res := callFindingTool(t, newTestMCPServer(c, ToolSetDefault, Defaults{}), tt.tool, tt.args)

			text := resultText(t, res)
			require.False(t, res.IsError, text)
			require.Contains(t, text, tt.want)
			require.NotContains(t, text, testSecret)
			require.LessOrEqual(t, len(text), max(tt.wantLen, 4096))
		})
	}
}

func TestCutNeverLeavesPartOfASecret(t *testing.T) {
	text := "key " + testSecret + " end"
	cut, _ := paragraph(text, 20)
	for _, got := range []string{oneLine(text, 20), cut} {
		require.Contains(t, got, "key [secret")
		require.NotContains(t, got, testSecret[:4])
	}
}

func TestResourceTextHasNoSecrets(t *testing.T) {
	c, _ := routeClient(routes{"/context/repositories": `{"repositories":[{"id":"1","name":"` + testSecret + `"}]}`})
	s := server.NewMCPServer("test", "1", server.WithResourceCapabilities(false, false))
	registerResources(s, c, Defaults{})
	out := handle(t, s, "resources/read", map[string]any{"uri": "nullify://repos"})
	require.Contains(t, out, "secret withheld")
	require.NotContains(t, out, testSecret)
}

func TestScanDiffCoversNewFiles(t *testing.T) {
	dir := t.TempDir()
	out, err := exec.Command("git", "-C", dir, "init").CombinedOutput()
	require.NoError(t, err, string(out))
	unsafe := "package app\n\nimport \"crypto/tls\"\n\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "new.go"), []byte(unsafe), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "header.go"), []byte("++ x\n"+unsafe), 0o600))
	require.NoError(t, os.Symlink("new.go", filepath.Join(dir, "link.go")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "huge.go"), []byte(strings.Repeat("// a\n", 1<<18)), 0o600))
	c, _ := routeClient(nil)
	s := newTestMCPServer(c, ToolSetDefault, Defaults{WorkspaceDir: dir})

	tests := []struct {
		name           string
		args           map[string]any
		wantFindings   []string
		wantNotScanned []string
	}{
		{name: "working tree", wantFindings: []string{"header.go:6", "new.go:5"},
			wantNotScanned: []string{"unsafe code in huge.go: larger than 1048576 bytes", "unsafe code in link.go: not a regular file"}},
		{name: "staged", args: map[string]any{"staged": true}, wantFindings: []string{}, wantNotScanned: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got diffSecurityResult
			require.NoError(t, json.Unmarshal([]byte(resultText(t, callFindingTool(t, s, scanDiffTool, tt.args))), &got))
			findings := []string{}
			for _, f := range got.SASTFindings {
				findings = append(findings, f.File+":"+string(rune('0'+f.Line)))
			}
			require.Equal(t, tt.wantFindings, findings)
			require.Equal(t, tt.wantNotScanned, got.NotScanned)
		})
	}
}
