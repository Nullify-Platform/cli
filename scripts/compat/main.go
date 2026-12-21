// compat checks a CLI binary against a live Nullify instance. It runs every
// read-only API command and calls every read-only MCP tool, and writes a JSON
// report. It never sends a write to the instance: commands that are not GET
// requests and MCP tools that are not read-only are recorded as skipped.
//
// With --spec, every API command route is checked against the bundle, including
// commands that cannot run without arguments. Each API command or MCP tool
// that changes state runs against a local
// capture server instead, with a dummy token, and the requests it sends are
// checked against the OpenAPI bundle: the method and path must exist, and
// every top-level JSON body field must be a property of the request schema.
// The report also gets a coverage section that lists each spec operation no
// command routes to. An operation the command generator leaves out on purpose
// is classified "excluded: <reason>"; every other one is "uncovered".
//
// Usage:
//
//	NULLIFY_HOST=<instance>.nullify.ai NULLIFY_TOKEN=<token> \
//	  go run ./scripts/compat [--bin bin/cli] [--spec bundle.yaml] [--out report.json]
//
// A service deployed apart from the bundle has its own public spec. Pass it
// with --service-spec <route prefix>=<file> (repeatable, requires --spec), for
// example --service-spec /pkgfirewall=pkgfirewall-openapi-public.yaml. Routes
// under the prefix are then checked against that spec only, and the bundle's
// routes under the prefix are ignored.
//
// With --fixtures and --spec, a JSON file supplies read-command arguments:
//
//	{"nullify api context get-project":{"args":["repo-id","project-id"],"flags":{"page-size":"1","prefer-url":"true"}}}
//
// Each key must name a read-only API command. Flags must be query parameters
// in the bundle and local flags in the command snapshot. Global overrides
// are refused. Missing fixtures retain the normal skip behavior. Fixture
// values are not included in reports. MCP read arguments use --mcp-fixtures
// with a separate JSON file:
//
// {"get_sbom":{"repository_id":"repo-id","project_id":"project-id"}}
//
// Both the snapshot and server must mark each fixture tool read-only. Input
// schemas validate arguments before calls. Missing fixtures retain skips.
//
// With --mcp-url, the MCP server at that URL is also checked over Streamable
// HTTP, for example --mcp-url https://mcp.nullify.ai/mcp. Its bearer token is
// read from NULLIFY_MCP_TOKEN, which is ignored without --mcp-url. Its results
// have the target "hosted". Redirects are not followed.
//
// With --mcp-bridge, the same server is also checked through the binary's
// relay, 'mcp serve --remote --remote-url <mcp-url>', which gets the token
// in NULLIFY_MCP_TOKEN. Its results have the target "bridge".
//
// The binary reads the host and token from the environment. The token is
// never passed as an argument and never written to the report.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/nullify-platform/cli/internal/commands"
	"github.com/nullify-platform/cli/internal/mcp"
)

const (
	exitFailed = 1
	exitUsage  = 2
)

var errMissingEnv = errors.New("NULLIFY_HOST and NULLIFY_TOKEN must be set")

type config struct {
	bin         string
	surface     string
	tools       string
	fixtures    string
	mcpFixtures string
	mcpURL      string
	mcpBridge   bool
	spec        string
	services    serviceSpecFlag
	out         string
	timeout     time.Duration
	parallel    int
	host        string
	token       string
	mcpToken    string
}

func main() {
	cfg := config{host: os.Getenv("NULLIFY_HOST"), token: os.Getenv("NULLIFY_TOKEN"), mcpToken: os.Getenv(hostedTokenEnv)}
	flag.StringVar(&cfg.bin, "bin", "bin/cli", "CLI binary to check")
	flag.StringVar(&cfg.surface, "surface", "spec/command-surface.tsv", "command snapshot that lists the commands to run")
	flag.StringVar(&cfg.tools, "tools", "spec/mcp-tools.tsv", "MCP tool snapshot that lists the tools to call")
	flag.StringVar(&cfg.spec, "spec", "", "OpenAPI bundle to check all API command routes and write request shapes against; without it, writes are skipped")
	flag.Var(&cfg.services, "service-spec", "<route prefix>=<OpenAPI file> of a service deployed apart from the bundle; its routes are checked against this file; repeatable; requires --spec")
	flag.StringVar(&cfg.fixtures, "fixtures", "", "JSON file of read-command args and query flags; requires --spec")
	flag.StringVar(&cfg.mcpFixtures, "mcp-fixtures", "", "JSON file mapping read-only MCP tool names to input arguments")
	flag.StringVar(&cfg.mcpURL, "mcp-url", "", "also check the MCP server at this https URL over Streamable HTTP, with the token in "+hostedTokenEnv)
	flag.BoolVar(&cfg.mcpBridge, "mcp-bridge", false, "also check the --mcp-url server through the binary's relay, 'mcp serve --remote'")
	flag.StringVar(&cfg.out, "out", "", "write the report to this file instead of stdout")
	flag.DurationVar(&cfg.timeout, "timeout", 25*time.Second, "time limit for one command or tool call")
	flag.IntVar(&cfg.parallel, "parallel", 4, "number of commands to run at the same time")
	flag.Parse()

	report, err := run(context.Background(), cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "compat:", err)
		os.Exit(exitUsage)
	}

	if err := writeReport(cfg.out, report); err != nil {
		fmt.Fprintln(os.Stderr, "compat:", err)
		os.Exit(exitUsage)
	}
	fmt.Fprintf(os.Stderr, "compat: %d pass, %d fail, %d skip\n", report.Totals[statusPass], report.Totals[statusFail], report.Totals[statusSkip])
	if report.Totals[statusFail] > 0 {
		os.Exit(exitFailed)
	}
}

func run(ctx context.Context, cfg config) (Report, error) {
	if cfg.host == "" || cfg.token == "" {
		return Report{}, errMissingEnv
	}
	if cfg.parallel < 1 {
		return Report{}, fmt.Errorf("--parallel must be at least 1, got %d", cfg.parallel)
	}
	if len(cfg.services) > 0 && cfg.spec == "" {
		return Report{}, errors.New("--service-spec requires --spec")
	}
	if cfg.mcpBridge && cfg.mcpURL == "" {
		return Report{}, errBridgeNeedsURL
	}
	var hostedURL *url.URL
	if cfg.mcpURL != "" {
		u, err := parseHostedURL(cfg.mcpURL)
		if err != nil {
			return Report{}, err
		}
		if cfg.mcpToken == "" {
			return Report{}, errMissingHostedToken
		}
		hostedURL = u
	}

	surfaceText, err := os.ReadFile(cfg.surface)
	if err != nil {
		return Report{}, err
	}
	surface, err := commands.ParseSurface(string(surfaceText))
	if err != nil {
		return Report{}, err
	}
	toolsText, err := os.ReadFile(cfg.tools)
	if err != nil {
		return Report{}, err
	}
	tools, err := mcp.ParseToolSurface(string(toolsText))
	if err != nil {
		return Report{}, err
	}

	cfg.bin, err = exec.LookPath(cfg.bin)
	if err != nil {
		return Report{}, err
	}
	cfg.bin, err = filepath.EvalSymlinks(cfg.bin)
	if err != nil {
		return Report{}, err
	}
	cfg.bin, err = filepath.Abs(cfg.bin)
	if err != nil {
		return Report{}, err
	}

	var spec *apiSpec
	if cfg.spec != "" {
		spec, err = loadSpec(cfg.spec)
		if err != nil {
			return Report{}, err
		}
		spec, err = withServiceSpecs(spec, cfg.services, surface)
		if err != nil {
			return Report{}, err
		}
	}
	fixtures, err := loadReadFixtures(cfg.fixtures, surface, spec)
	if err != nil {
		return Report{}, err
	}

	mcpFixtures, err := loadMCPReadFixtures(cfg.mcpFixtures)
	if err != nil {
		return Report{}, err
	}

	var shape *shapeChecker
	var shapeHome string
	if cfg.spec != "" {
		dir, err := os.MkdirTemp("", "nullify-compat-")
		if err != nil {
			return Report{}, err
		}
		defer os.RemoveAll(dir)
		dir, err = filepath.Abs(dir)
		if err != nil {
			return Report{}, err
		}
		shapeHome = dir
		capture, err := newCaptureServer(dir)
		if err != nil {
			return Report{}, err
		}
		defer capture.Close()
		shape = &shapeChecker{spec: spec, capture: capture, run: shapeRunner(cfg.bin, dir, capture.caFile)}
	}

	results := checkCommands(ctx, surface, execRunner(cfg.bin), shape, cfg.token, cfg.timeout, cfg.parallel, fixtures)

	toolResults, err := checkMCPBinary(ctx, cfg.bin, tools, cfg.token, cfg.timeout, mcpFixtures)
	if err != nil {
		results = append(results, Result{Name: "nullify mcp serve", Kind: kindMCPSurface, Status: statusFail, Error: sanitize(err.Error(), cfg.token)})
	}
	results = append(results, toolResults...)

	if hostedURL != nil {
		results = append(results, checkHostedMCP(ctx, hostedURL, tools, cfg.mcpToken, cfg.timeout, nil, mcpFixtures)...)
	}
	if hostedURL != nil && cfg.mcpBridge {
		results = append(results, checkBridgeMCP(ctx, cfg.bin, hostedURL, tools, cfg.mcpToken, cfg.timeout, mcpFixtures)...)
	}

	if shape != nil {
		writeResults, err := checkMCPWriteBinary(ctx, cfg.bin, tools, shape, shapeHome, cfg.timeout)
		if err != nil {
			results = append(results, Result{Name: "nullify mcp serve", Kind: kindMCPWriteShape, Status: statusFail, Error: sanitize(err.Error(), cfg.token)})
		}
		results = append(results, writeResults...)
	}
	if shape != nil {
		results = append(results, checkCommandContracts(surface, shape.spec)...)
	}

	report := newReport(cfg.bin, results)
	if shape != nil {
		report.Coverage = checkCoverage(surface, shape.spec)
	}
	return report, nil
}

func writeReport(path string, report Report) error {
	var out io.Writer = os.Stdout
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
