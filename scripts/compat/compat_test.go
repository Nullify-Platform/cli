package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/commands"
	climcp "github.com/nullify-platform/cli/internal/mcp"
)

const testToken = "compat-test-token-0123456789"

// TestMain lets the test binary act as a fake CLI for the exec runner test.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "mcp" && slices.Contains(os.Args, "--remote") {
		os.Exit(fakeRelayCLI())
	}
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		os.Exit(fakeMCPWriteCLI())
	}
	if os.Getenv("COMPAT_RUN_HARNESS") == "1" {
		main()
		os.Exit(0)
	}
	switch os.Getenv("COMPAT_FAKE_CLI") {
	case "1":
		os.Exit(fakeCLI())
	case "shape":
		os.Exit(fakeWriteCLI())
	}
	if len(os.Args) > 1 && os.Args[1] == "api" {
		os.Exit(fakeWriteCLI())
	}
	os.Exit(m.Run())
}

func fakeCLI() int {
	token := os.Getenv("NULLIFY_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "no token in the environment")
		return 4
	}
	for _, arg := range os.Args[1:] {
		if strings.Contains(arg, token) {
			fmt.Fprintln(os.Stderr, "token in the arguments")
			return 3
		}
	}
	fmt.Fprintf(os.Stderr, "Error: API error 404 on /admin/me: not found for %s\n", token)
	return 1
}

func TestRunRefusesWithoutHostOrToken(t *testing.T) {
	tests := []struct {
		name, host, token string
	}{
		{"no host", "", testToken},
		{"no token", "acme.nullify.ai", ""},
		{"neither", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := run(context.Background(), config{host: tt.host, token: tt.token, parallel: 1})
			if !errors.Is(err, errMissingEnv) {
				t.Fatalf("run() error = %v, want %v", err, errMissingEnv)
			}
		})
	}
}

func TestCheckCommands(t *testing.T) {
	surface := []commands.SurfaceEntry{
		{Command: "nullify api"},
		{Command: "nullify api admin list-me", Route: "GET /admin/me"},
		{Command: "nullify api admin list-denied", Route: "GET /admin/denied"},
		{Command: "nullify api admin list-flagged", Route: "GET /admin/flagged"},
		{Command: "nullify api admin list-slow", Route: "GET /admin/slow"},
		{Command: "nullify api admin create-thing", Route: "POST /admin/things"},
		{Command: "nullify api admin delete-thing", Route: "DELETE /admin/things/{id}", Args: "<id>"},
		{Command: "nullify api admin get-thing", Route: "GET /admin/things/{id}", Args: "<id>"},
	}

	var mu sync.Mutex
	var ran []string
	run := func(ctx context.Context, args []string) (string, error) {
		mu.Lock()
		ran = append(ran, strings.Join(args, " "))
		mu.Unlock()

		switch args[len(args)-1] {
		case "list-me":
			return "", nil
		case "list-denied":
			return "Error: API error 403 on /admin/denied: token " + testToken + " is not allowed", errors.New("exit status 1")
		case "list-flagged":
			return `Error: required flag(s) "repo" not set`, errors.New("exit status 1")
		case "list-slow":
			<-ctx.Done()
			return "", ctx.Err()
		}
		t.Errorf("unexpected command %v", args)
		return "", nil
	}

	results := checkCommands(context.Background(), surface, run, nil, testToken, 50*time.Millisecond, 2)

	want := []struct {
		name, status string
		httpStatus   int
	}{
		{"nullify api admin list-me", statusPass, 0},
		{"nullify api admin list-denied", statusFail, http.StatusForbidden},
		{"nullify api admin list-flagged", statusSkip, 0},
		{"nullify api admin list-slow", statusFail, 0},
		{"nullify api admin create-thing", statusSkip, 0},
		{"nullify api admin delete-thing", statusSkip, 0},
		{"nullify api admin get-thing", statusSkip, 0},
	}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(results), len(want), results)
	}
	for i, w := range want {
		got := results[i]
		if got.Name != w.name || got.Status != w.status || got.HTTPStatus != w.httpStatus {
			t.Errorf("result %d = %+v, want name %q status %q http %d", i, got, w.name, w.status, w.httpStatus)
		}
		if strings.Contains(got.Error, testToken) {
			t.Errorf("result %d error holds the token: %q", i, got.Error)
		}
	}

	slices.Sort(ran)
	wantRan := []string{"api admin list-denied", "api admin list-flagged", "api admin list-me", "api admin list-slow"}
	if !slices.Equal(ran, wantRan) {
		t.Errorf("ran %v, want %v", ran, wantRan)
	}
}

func TestExecRunnerPassesTokenOnlyInTheEnvironment(t *testing.T) {
	t.Setenv("COMPAT_FAKE_CLI", "1")
	t.Setenv("NULLIFY_TOKEN", testToken)

	got := checkCommand(context.Background(), "nullify api admin list-me", execRunner(os.Args[0]), testToken, 10*time.Second)

	if got.Status != statusFail || got.HTTPStatus != http.StatusNotFound {
		t.Fatalf("result = %+v, want fail with HTTP 404", got)
	}
	if strings.Contains(got.Error, testToken) || !strings.Contains(got.Error, "[redacted]") {
		t.Errorf("error = %q, want the token redacted", got.Error)
	}
}

func TestSanitizeShortensLongText(t *testing.T) {
	got := sanitize(strings.Repeat("body ", 200), "")
	if len(got) > maxErrorLen+3 {
		t.Errorf("sanitize() length = %d, want at most %d", len(got), maxErrorLen+3)
	}
}

func TestCheckMCP(t *testing.T) {
	s := server.NewMCPServer("fake", "1", server.WithToolCapabilities(true))
	readOnly := mcpgo.WithReadOnlyHintAnnotation(true)
	ok := func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText("[]"), nil
	}
	mustNotCall := func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		t.Error("a tool that is not read-only was called")
		return mcpgo.NewToolResultText("{}"), nil
	}
	s.AddTool(mcpgo.NewTool("list_ok", readOnly), ok)
	s.AddTool(mcpgo.NewTool("list_denied", readOnly), func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultError("Error: API error 401 on /findings: bad token " + testToken), nil
	})
	s.AddTool(mcpgo.NewTool("get_one", readOnly, mcpgo.WithString("id", mcpgo.Required())), mustNotCall)
	s.AddTool(mcpgo.NewTool("delete_one", mcpgo.WithDestructiveHintAnnotation(true)), mustNotCall)
	s.AddTool(mcpgo.NewTool("write_one"), mustNotCall)
	s.AddTool(mcpgo.NewTool("marked_write_in_snapshot", readOnly), mustNotCall)

	snapshot := []climcp.ToolEntry{
		{Name: "list_ok", Annotation: "read-only"},
		{Name: "list_denied", Annotation: "read-only"},
		{Name: "marked_write_in_snapshot", Annotation: "destructive"},
		{Name: "list_removed", Annotation: "read-only"},
	}

	c, err := client.NewInProcessClient(s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	results, err := checkMCP(context.Background(), c, snapshot, testToken, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]struct {
		kind, status string
		httpStatus   int
	}{
		"list_removed":             {kindMCPSurface, statusFail, 0},
		"delete_one":               {kindMCPTool, statusSkip, 0},
		"get_one":                  {kindMCPTool, statusSkip, 0},
		"list_denied":              {kindMCPTool, statusFail, http.StatusUnauthorized},
		"list_ok":                  {kindMCPTool, statusPass, 0},
		"marked_write_in_snapshot": {kindMCPTool, statusSkip, 0},
		"write_one":                {kindMCPTool, statusSkip, 0},
	}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(results), len(want), results)
	}
	for _, got := range results {
		w, found := want[got.Name]
		if !found || got.Kind != w.kind || got.Status != w.status || got.HTTPStatus != w.httpStatus {
			t.Errorf("result %+v, want %+v", got, w)
		}
		if strings.Contains(got.Error, testToken) {
			t.Errorf("%s error holds the token: %q", got.Name, got.Error)
		}
	}
}

// TestCheckMCPAgainstTheCLIServer runs the check against the CLI's own MCP
// server, backed by a fake API, and fails if a tool that is not read-only
// sends a request or a tool in the snapshot is not served.
func TestCheckMCPAgainstTheCLIServer(t *testing.T) {
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut, http.MethodPatch, http.MethodDelete:
			t.Errorf("write request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer fake.Close()

	snapshotText, err := os.ReadFile("../../spec/mcp-tools.tsv")
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := climcp.ParseToolSurface(string(snapshotText))
	if err != nil {
		t.Fatal(err)
	}

	c, err := client.NewInProcessClient(cliServer(fake))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	results, err := checkMCP(context.Background(), c, snapshot, testToken, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	annotations := map[string]string{}
	for _, e := range snapshot {
		annotations[e.Name] = e.Annotation
	}
	counts := map[string]int{}
	for _, r := range results {
		counts[r.Status]++
		if r.Kind == kindMCPSurface {
			t.Errorf("snapshot tool not served: %+v", r)
		}
		if annotation, ok := annotations[r.Name]; ok && annotation != "read-only" && r.Status != statusSkip {
			t.Errorf("%s tool %s was called: %+v", annotation, r.Name, r)
		}
	}
	if counts[statusPass]+counts[statusFail] == 0 {
		t.Errorf("no tool was called: %v", counts)
	}
	t.Logf("results: %v", counts)
}

func cliServer(fake *httptest.Server) *server.MCPServer {
	apiClient := api.NewClient("acme.nullify.ai", testToken, nil, api.WithHTTPClient(fake.Client()))
	apiClient.BaseURL = fake.URL
	orgs := climcp.Orgs{
		Resolve: func(context.Context, string) (map[string]string, string, error) { return nil, "", nil },
		List:    func(context.Context) (any, error) { return []string{}, nil },
	}
	return climcp.NewServer(apiClient, climcp.ToolSetAll, orgs, climcp.Defaults{})
}

func TestCommandSkipReason(t *testing.T) {
	tests := []struct {
		route, args string
		skip        bool
	}{
		{"GET /admin/me", "", false},
		{"POST /admin/things", "", true},
		{"DELETE /admin/things", "", true},
		{"GET /admin/things/{id}", "<id>", true},
		{"GET /manager/campaigns/metrics/refresh", "", true},
		{"GET /admin/integrations/jira/install", "", true},
		{"GET /admin/integrations/linear/install", "", true},
		{"GET /admin/integrations/slack/install", "", true},
		{"GET /admin/access/me", "", true},
		{"GET /admin/teams/appzip", "", true},
		{"GET /dast/bughunt/config", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.route, func(t *testing.T) {
			reason := commandSkipReason(commands.SurfaceEntry{Command: "nullify api x", Route: tt.route, Args: tt.args})
			if (reason != "") != tt.skip {
				t.Errorf("commandSkipReason(%q) = %q, want skip %v", tt.route, reason, tt.skip)
			}
		})
	}
}
