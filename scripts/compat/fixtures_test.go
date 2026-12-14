package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/commands"
)

func fixtureSurface() []commands.SurfaceEntry {
	return []commands.SurfaceEntry{
		{Command: "nullify api demo get-item", Args: "<id>", Route: "GET /demo/items/{id}", Flags: []string{"query", "host", "nullify-token", "verbose"}},
		{Command: "nullify api demo create-item", Route: "POST /demo/items"},
		{Command: "nullify api demo refresh", Route: "GET /manager/campaigns/metrics/refresh"},
	}
}

func fixtureSpec() *apiSpec {
	return &apiSpec{routes: []specRoute{
		{template: "/demo/items/{id}", methods: map[string]*bodyFields{"GET": nil}, readParameters: []readParameter{{Name: "query", In: "query", Required: true}, {Name: "host", In: "query"}, {Name: "nullifyToken", In: "query"}, {Name: "verbose", In: "query"}}},
	}}
}

func TestLoadReadFixtures(t *testing.T) {
	tests := []struct {
		name, text string
		spec       *apiSpec
		wantErr    string
	}{
		{"valid", `{"nullify api demo get-item":{"args":["item-1"],"flags":{"query":"a b"}}}`, fixtureSpec(), ""},
		{"no spec", `{}`, nil, "--fixtures requires --spec"},
		{"malformed", `{`, fixtureSpec(), "invalid read fixtures JSON"},
		{"oversized", `{}` + strings.Repeat(" ", 1<<20) + `invalid`, fixtureSpec(), "invalid read fixtures JSON"},
		{"null", `null`, fixtureSpec(), "invalid read fixtures JSON"},
		{"trailing", `{} {}`, fixtureSpec(), "invalid read fixtures JSON"},
		{"unknown field", `{"nullify api demo get-item":{"token":"secret"}}`, fixtureSpec(), "invalid read fixtures JSON"},
		{"unknown command", `{"nullify api other":{}}`, fixtureSpec(), "read fixtures must name known read-only API commands"},
		{"write", `{"nullify api demo create-item":{}}`, fixtureSpec(), "read fixtures must name known read-only API commands"},
		{"state changing get", `{"nullify api demo refresh":{}}`, fixtureSpec(), "read fixtures must name known read-only API commands"},
		{"arity", `{"nullify api demo get-item":{"args":[]}}`, fixtureSpec(), "invalid fixture argument count"},
		{"missing required flag", `{"nullify api demo get-item":{"args":["item-1"]}}`, fixtureSpec(), "fixture is missing a required query flag"},
		{"unknown flag", `{"nullify api demo get-item":{"args":["item-1"],"flags":{"exe":"secret"}}}`, fixtureSpec(), "invalid or unsafe fixture flag"},
		{"host override", `{"nullify api demo get-item":{"args":["item-1"],"flags":{"host":"secret"}}}`, fixtureSpec(), "invalid or unsafe fixture flag"},
		{"token override", `{"nullify api demo get-item":{"args":["item-1"],"flags":{"nullify-token":"secret"}}}`, fixtureSpec(), "invalid or unsafe fixture flag"},
		{"verbose override", `{"nullify api demo get-item":{"args":["item-1"],"flags":{"verbose":"true"}}}`, fixtureSpec(), "invalid or unsafe fixture flag"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "fixtures.json")
			if err := os.WriteFile(path, []byte(tt.text), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := loadReadFixtures(path, fixtureSurface(), tt.spec)
			var message string
			if err != nil {
				message = err.Error()
			}
			if message != tt.wantErr {
				t.Fatalf("error = %q, want %q", message, tt.wantErr)
			}
			if tt.wantErr == "" && !reflect.DeepEqual(got["nullify api demo get-item"], readFixture{Args: []string{"item-1"}, Flags: map[string]string{"query": "a b"}}) {
				t.Fatalf("wrong fixture: %#v", got)
			}
		})
	}
}

func TestFixtureArgumentsRefusePathInjection(t *testing.T) {
	for _, value := range []string{"", ".", "..", "../refresh", "%2frefresh", "a?b", "a#b", "a\\b", "--host=other", "a\nb"} {
		t.Run(value, func(t *testing.T) {
			err := validateReadFixture(fixtureSurface()[0], readFixture{Args: []string{value}, Flags: map[string]string{"query": "test"}}, fixtureSpec())
			if err == nil || err.Error() != "invalid fixture path argument" {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestReadFixtureRunsSkippedCommand(t *testing.T) {
	e := fixtureSurface()[0]
	fixture := readFixture{Args: []string{"item-1"}, Flags: map[string]string{"query": "literal $(command) --host=other"}}
	var gotArgs []string
	run := func(_ context.Context, args []string) (string, error) { gotArgs = args; return "", nil }
	results := checkCommands(context.Background(), []commands.SurfaceEntry{e}, run, nil, testToken, time.Second, 1, readFixtures{e.Command: fixture})
	wantArgs := []string{"api", "demo", "get-item", "--query=literal $(command) --host=other", "--", "item-1"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %#v, want %#v", gotArgs, wantArgs)
	}
	if len(results) != 1 || results[0].Status != statusPass || results[0].Name != e.Command {
		t.Fatalf("results = %#v", results)
	}
	gotArgs = nil
	results = checkCommands(context.Background(), []commands.SurfaceEntry{e}, run, nil, testToken, time.Second, 1)
	if gotArgs != nil || results[0].Status != statusSkip {
		t.Fatalf("missing fixture: args=%v results=%v", gotArgs, results)
	}
}

func TestFixtureErrorsHideValues(t *testing.T) {
	fixture := readFixture{Args: []string{"private-id"}, Flags: map[string]string{"query": "private-query"}}
	run := func(context.Context, []string) (string, error) {
		return "required flag(s) " + testToken + " private-id private-query", errors.New("private-id")
	}
	got := checkFixtureCommand(context.Background(), "nullify api demo get-item", fixture, run, testToken, time.Second)
	if got.Status != statusFail || got.Error != "fixture read command failed" {
		t.Fatalf("result = %#v", got)
	}
	text, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{testToken, "private-id", "private-query"} {
		if strings.Contains(string(text), value) {
			t.Fatal("fixture value leaked")
		}
	}
}

func TestInvalidFixtureStopsBeforeExecution(t *testing.T) {
	dir := t.TempDir()
	surfacePath := filepath.Join(dir, "surface.tsv")
	toolsPath := filepath.Join(dir, "tools.tsv")
	specPath := filepath.Join(dir, "spec.yaml")
	fixturesPath := filepath.Join(dir, "fixtures.json")
	for path, text := range map[string]string{
		surfacePath: commands.FormatSurface(fixtureSurface()), toolsPath: "", specPath: "paths:\n  /demo/items/{id}:\n    get: {}\n", fixturesPath: `{"nullify api demo create-item":{}}`,
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, err = run(context.Background(), config{bin: bin, surface: surfacePath, tools: toolsPath, spec: specPath, fixtures: fixturesPath, host: "unused.invalid", token: testToken, parallel: 1, timeout: time.Second})
	if err == nil || err.Error() != "read fixtures must name known read-only API commands" {
		t.Fatalf("error = %v", err)
	}
}

func TestReadFixtureCallsBuiltCLI(t *testing.T) {
	bin := os.Getenv("COMPAT_TEST_BIN")
	if bin == "" {
		t.Skip("COMPAT_TEST_BIN is not set")
	}
	home := t.TempDir()
	capture, err := newCaptureServer(home)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	queries := make(chan url.Values, 1)
	capture.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries <- r.URL.Query()
		capture.record(w, r)
	})
	id, host := capture.slot()
	e := commands.SurfaceEntry{Command: "nullify api context get-project", Args: "<repositoryId> <projectId>", Route: "GET /context/sboms/repository/{repositoryId}/project/{projectId}", Flags: []string{"page-size", "prefer-url"}}
	fixture := readFixture{Args: []string{"repo-1", "project-1"}, Flags: map[string]string{"page-size": "1", "prefer-url": "true"}}
	runner := shapeRunner(bin, home, capture.caFile)
	results := checkCommands(context.Background(), []commands.SurfaceEntry{e}, func(ctx context.Context, args []string) (string, error) { return runner(ctx, args, host) }, nil, testToken, 5*time.Second, 1, readFixtures{e.Command: fixture})
	if len(results) != 1 || results[0].Status != statusPass {
		t.Fatalf("results = %#v", results)
	}
	query := <-queries
	if query.Get("pageSize") != "1" || query.Get("preferUrl") != "true" {
		t.Fatalf("query = %v", query)
	}
	requests := capture.take(id)
	if len(requests) != 1 || requests[0].Method != "GET" || requests[0].Path != "/context/sboms/repository/repo-1/project/project-1" {
		t.Fatalf("requests = %#v", requests)
	}
}

func TestRunFixtureReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NULLIFY_HOST", "https://unused.invalid")
	t.Setenv("NULLIFY_TOKEN", shapeToken)
	t.Setenv("COMPAT_PARENT_SECRET", "")
	dir := t.TempDir()
	surface := filepath.Join(dir, "surface.tsv")
	tools := filepath.Join(dir, "tools.tsv")
	spec := filepath.Join(dir, "spec.yaml")
	fixtures := filepath.Join(dir, "fixtures.json")
	for path, text := range map[string]string{
		surface: commands.FormatSurface(fixtureSurface()[:1]), tools: "", spec: "paths:\n  /demo/items/{id}:\n    parameters:\n      - {name: query, in: query, required: true}\n    get: {}\n", fixtures: `{"nullify api demo get-item":{"args":["item-1"],"flags":{"query":"private-query"}}}`,
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name, fixture string
		wantExit      int
		wantStatus    string
	}{
		{"no fixture", "", 0, statusSkip}, {"fixture failure", fixtures, 1, statusFail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"--bin", os.Args[0], "--surface", surface, "--tools", tools, "--spec", spec, "--parallel", "1", "--timeout", "2s"}
			if tt.fixture != "" {
				args = append(args, "--fixtures", tt.fixture)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
			cmd.Env = append(os.Environ(), "COMPAT_RUN_HARNESS=1")
			output, err := cmd.Output()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tt.wantExit {
				t.Fatalf("exit: %v, output: %s", err, output)
			}
			var report Report
			if err := json.Unmarshal(output, &report); err != nil {
				t.Fatal(err)
			}
			if len(report.Results) == 0 || report.Results[0].Status != tt.wantStatus {
				t.Fatalf("report = %#v", report)
			}
			if report.Totals[statusFail] != tt.wantExit {
				t.Fatalf("totals = %v", report.Totals)
			}
			if strings.Contains(string(output), "private-query") || strings.Contains(string(output), "item-1") {
				t.Fatal("fixture values leaked")
			}
		})
	}
}
