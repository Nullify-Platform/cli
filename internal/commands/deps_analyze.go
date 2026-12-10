package commands

// RegisterDepsAnalyzeCommand wires `nullify deps analyze` — a hand-written
// CI-pipeline workflow that detects changed dependencies between two
// commits and requests malware analysis for each via scpm's public API.
//
// Follows the RegisterContextPushCommand pattern (same file pkg,
// cobra-based, built on top of the generic api.Client for auth). The
// scpm calls are hand-rolled HTTP POSTs rather than generated API
// methods because scpm's OpenAPI regen happens in a separate pipeline
// — the generator will replace this file with a thinner version once
// the spec lands in the cli repo.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/ci"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/scan"
	"github.com/nullify-platform/cli/internal/scan/manifest"
	"github.com/spf13/cobra"
)

// Stable exit-code table so CI operators can gate merges. These mirror
// the global codes in cmd/cli/cmd/exitcodes.go where they overlap (1 =
// transient/retry, 2 = invalid invocation) and add the deps-specific
// severity codes 10/20/30. They live here rather than in the cmd package
// because cmd imports commands — referencing the cmd constants would be
// an import cycle.
const (
	exitVulnerableFound   = 10
	exitSuspiciousFound   = 20
	exitMaliciousFound    = 30
	exitInvalidInvocation = 2
	exitTransientFailure  = 1
)

// Default polling cadence/cap for --wait. Analysis is asynchronous, so
// without --wait the first response usually carries an empty verdict.
const (
	defaultWaitTimeout  = 5 * time.Minute
	defaultWaitInterval = 5 * time.Second
)

// terminalStatuses are the job statuses we treat as "done" when polling.
// The exact strings originate in vuln-database (queued, running, completed,
// failed, cancelled, timed_out); this set is intentionally broad so an
// unanticipated terminal label still ends the poll rather than spinning to
// the --wait timeout. A populated verdict is also treated as terminal
// regardless of status. A cache hit is not: vuln-database reports a hit for
// a job that is still queued or running.
var terminalStatuses = map[string]bool{
	"completed": true, "complete": true,
	"succeeded": true, "success": true,
	"failed": true, "failure": true,
	"error": true, "cancelled": true, "canceled": true,
	"timed_out": true, "timed-out": true, "timeout": true,
}

// RegisterDepsAnalyzeCommand attaches `deps analyze` to the given
// parent command. api.Client is reused for auth (BaseURL + Token) —
// even though the scpm calls aren't in the generated surface yet,
// credentials and host come from the same source as every other
// nullify command.
func RegisterDepsAnalyzeCommand(parent *cobra.Command, getClient ClientFactory) {
	var depsCmd *cobra.Command
	for _, c := range parent.Commands() {
		if c.Name() == "deps" {
			depsCmd = c
			break
		}
	}
	if depsCmd == nil {
		depsCmd = &cobra.Command{
			Use:   "deps",
			Short: "Dependency analysis commands",
		}
		parent.AddCommand(depsCmd)
	}

	var (
		baseRef         string
		headRef         string
		repoPath        string
		wait            bool
		waitTimeout     time.Duration
		waitInterval    time.Duration
		failOn          string
		outputFormat    string
		idempotencySeed string
	)

	analyzeCmd := &cobra.Command{
		Use:   "analyze",
		Short: "Detect changed dependencies + request malware analysis",
		Long: `Analyse dependencies that changed between two commits.

Detects the current CI/CD platform, computes the dependency diff
between --base (default: CI-provided target branch) and --head (default
HEAD), and requests malware analysis for each new or bumped dep via
scpm /scpm/dependencies/analyze.

Analysis is asynchronous: by default each dep is enqueued and the command
returns immediately with whatever verdict is already cached. Pass --wait
to poll every job together until all of them reach a terminal verdict or
--wait-timeout ends; a progress line goes to stderr on each poll.

The diff runs from the merge base of --base and --head, so changes that
reached the base branch after the branch point are not counted. A
package.json whose lockfile did not change is read too: each new or
changed range is analysed at the version it starts at, and a range with
no single version (such as "*" or a git URL) has no verdict.

The gate never passes a dependency without a verdict. A job that is still
queued or running, that failed, timed out or was cancelled, that completed
without a verdict, or whose verdict is inconclusive makes the run exit 1,
unless a malicious or suspicious verdict elsewhere fails it first. To only
queue analyses without gating, pass --fail-on=none.

Exit codes:
  0  no concerning findings (or --fail-on=none)
  10 vulnerable dependency detected
  20 suspicious malware signal
  30 confirmed (or unrecognised) malicious verdict
  2  invalid invocation
  1  transient failure / incomplete analysis: no verdict came back for
     at least one dependency (retry, or pass --wait)
`,
		// A verdict-based failure is a legitimate gate result, not a
		// usage error — don't dump cobra usage text on it.
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			client, err := getClient(ctx)
			if err != nil {
				return err
			}
			return runDepsAnalyze(ctx, client, depsAnalyzeOpts{
				BaseRef:         baseRef,
				HeadRef:         headRef,
				RepoPath:        repoPath,
				Wait:            wait,
				WaitTimeout:     waitTimeout,
				WaitInterval:    waitInterval,
				FailOn:          failOn,
				OutputFormat:    outputFormat,
				IdempotencySeed: idempotencySeed,
			})
		},
	}

	analyzeCmd.Flags().StringVar(&baseRef, "base", "", "Base commit SHA or ref; defaults to the CI-provided target branch")
	analyzeCmd.Flags().StringVar(&headRef, "head", "HEAD", "Head commit SHA or ref")
	analyzeCmd.Flags().StringVar(&repoPath, "repo", ".", "Path to the git repository")
	analyzeCmd.Flags().BoolVar(&wait, "wait", false, "Block until every analysis job reaches a terminal verdict")
	analyzeCmd.Flags().DurationVar(&waitTimeout, "wait-timeout", defaultWaitTimeout, "With --wait, stop polling every job after this long in total")
	analyzeCmd.Flags().DurationVar(&waitInterval, "wait-interval", defaultWaitInterval, "With --wait, delay between poll attempts")
	analyzeCmd.Flags().StringVar(&failOn, "fail-on", "malicious", "Exit non-zero when any finding of this severity or worse: vulnerable|suspicious|malicious|none")
	analyzeCmd.Flags().StringVar(&outputFormat, "format", "text", "Output format: text|json")
	analyzeCmd.Flags().StringVar(&idempotencySeed, "idempotency-seed", "", "Prefix for the scpm idempotency key, which is matched across all tenants, so make it unique to your org; by default no key is sent and scpm keys each job by tenant and package version")
	depsCmd.AddCommand(analyzeCmd)
}

type depsAnalyzeOpts struct {
	BaseRef         string
	HeadRef         string
	RepoPath        string
	Wait            bool
	WaitTimeout     time.Duration
	WaitInterval    time.Duration
	FailOn          string
	OutputFormat    string
	IdempotencySeed string
}

// scpmAnalyzeRequest / Response mirror the shape in
// scpm/internal/endpoints/dependencies_analyze_post.go. Kept in-file
// (not a shared client package) because until the OpenAPI
// regeneration cycle completes, these are the only structs the CLI
// needs.
type scpmAnalyzeRequest struct {
	Ecosystem       manifest.Ecosystem `json:"ecosystem"`
	Name            string             `json:"name"`
	Version         string             `json:"version"`
	PreviousVersion string             `json:"previousVersion,omitempty"`
	IdempotencyKey  string             `json:"idempotencyKey,omitempty"`
}

type scpmAnalyzeResponse struct {
	JobID    string  `json:"jobId"`
	Status   string  `json:"status"`
	CacheHit bool    `json:"cacheHit"`
	Verdict  Verdict `json:"verdict,omitempty"`
}

// analyzedDep pairs an actionable dependency with the outcome of its
// analyze call. One entry exists per actionable dep — including failures
// (Resp nil, Err set) — so rendering and gating never rely on two
// index-aligned slices staying in sync.
type analyzedDep struct {
	Dep  scan.ChangedDep      `json:"dep"`
	Resp *scpmAnalyzeResponse `json:"resp,omitempty"`
	Err  string               `json:"error,omitempty"`
}

func runDepsAnalyze(ctx context.Context, client *api.Client, opts depsAnalyzeOpts) error {
	if client == nil || client.BaseURL == "" {
		return exitError(exitInvalidInvocation, "no API client configured (run `nullify auth login` first)")
	}
	if err := validateFailOn(opts.FailOn); err != nil {
		return err
	}

	// Detect provider so we can auto-fill BaseRef when omitted + stamp
	// CI headers on every outbound request.
	provider, err := ci.Detect(ci.Default())
	if err != nil {
		return exitError(exitInvalidInvocation, "detect CI provider: %v", err)
	}

	base := opts.BaseRef
	if base == "" {
		base, err = provider.BaseRef(ctx, opts.RepoPath)
		if err != nil {
			return exitError(exitInvalidInvocation, "resolve base ref: %v", err)
		}
	}
	head := opts.HeadRef
	if head == "" {
		head, err = provider.HeadRef(ctx, opts.RepoPath)
		if err != nil {
			return exitError(exitInvalidInvocation, "resolve head ref: %v", err)
		}
	}
	// If caller passed symbolic refs, resolve to commits so the scpm
	// audit log shows the exact SHA.
	base, err = resolveCommit(ctx, opts.RepoPath, base)
	if err != nil {
		return exitError(exitInvalidInvocation, "resolve base %q: %v", base, err)
	}
	head, err = resolveCommit(ctx, opts.RepoPath, head)
	if err != nil {
		return exitError(exitInvalidInvocation, "resolve head %q: %v", head, err)
	}

	fmt.Fprintf(os.Stderr, "nullify deps analyze: %s (%s → %s)\n", provider.Platform(), short(base), short(head))

	changed, err := scan.Diff(ctx, opts.RepoPath, base, head, manifest.DefaultParsers())
	if err != nil {
		return exitError(exitTransientFailure, "compute dep diff: %v", err)
	}
	if len(changed) == 0 {
		fmt.Fprintln(os.Stderr, "nullify deps analyze: no dependency changes")
		return nil
	}

	// Only added and bumped deps have a new version worth analysing.
	actionable := make([]scan.ChangedDep, 0, len(changed))
	for _, d := range changed {
		if d.Kind == scan.KindAdded || d.Kind == scan.KindBumped {
			actionable = append(actionable, d)
		}
	}
	fmt.Fprintf(os.Stderr, "nullify deps analyze: %d changed, %d actionable\n", len(changed), len(actionable))

	analyzed := analyzeDeps(ctx, client, provider, actionable, opts, os.Stderr)

	if err := renderResults(opts.OutputFormat, analyzed); err != nil {
		return exitError(exitTransientFailure, "render: %v", err)
	}
	return depsGateResult(analyzed, opts.FailOn)
}

// buildIdempotencyKey combines the caller-supplied seed with the
// (ecosystem, name, version) tuple. Without a seed it returns "", so the
// request carries no key and scpm builds its own from the tenant ID and the
// same tuple. vuln-database looks keys up across every tenant, so a key the
// CLI built from the CI provider alone was shared by every tenant on that
// provider. The tenant-scoped key still lets re-runs and re-triggers of a
// flaky pipeline coalesce onto the same job and reuse its cached verdict.
func buildIdempotencyKey(seed string, d scan.ChangedDep) string {
	if seed == "" {
		seed = os.Getenv("NULLIFY_IDEMPOTENCY_SEED")
	}
	if seed == "" {
		return ""
	}
	return fmt.Sprintf("%s|%s|%s|%s", seed, d.Ecosystem, d.Name, d.Version)
}

// errNoSingleVersion reports a manifest range that names no single version to analyse.
const errNoSingleVersion = "the manifest names a range with no single version, so it cannot be analysed; update the lockfile"

// analyzeDeps POSTs one analyze request a dependency and, when --wait is set, polls every job that is not finished
// in one loop until all of them finish or one overall wait timeout ends. Re-POSTing with the same idempotency key
// coalesces onto the existing job (idempotent within 24h) and returns its updated status/verdict. Progress lines go
// to progress.
func analyzeDeps(
	ctx context.Context,
	client *api.Client,
	provider ci.Provider,
	deps []scan.ChangedDep,
	opts depsAnalyzeOpts,
	progress io.Writer,
) []analyzedDep {
	analyzed := make([]analyzedDep, len(deps))
	requests := make([]scpmAnalyzeRequest, len(deps))
	var pending []int
	for i, d := range deps {
		analyzed[i] = analyzedDep{Dep: d}
		if d.Version == "" {
			analyzed[i].Err = errNoSingleVersion
			fmt.Fprintf(progress, "  %s/%s (%s): %s\n", d.Ecosystem, d.Name, d.File, errNoSingleVersion)
			continue
		}
		requests[i] = scpmAnalyzeRequest{
			Ecosystem:       d.Ecosystem,
			Name:            d.Name,
			Version:         d.Version,
			PreviousVersion: d.PreviousVersion,
			IdempotencyKey:  buildIdempotencyKey(opts.IdempotencySeed, d),
		}
		resp, err := postSCPMAnalyze(ctx, client, provider, requests[i])
		if err != nil {
			analyzed[i].Err = err.Error()
			fmt.Fprintf(progress, "  %s/%s@%s: analyze failed: %v\n", d.Ecosystem, d.Name, d.Version, err)
			continue
		}
		analyzed[i].Resp = resp
		if !isTerminal(resp) {
			pending = append(pending, i)
		}
	}
	if !opts.Wait || len(pending) == 0 {
		return analyzed
	}

	interval := opts.WaitInterval
	if interval <= 0 {
		interval = defaultWaitInterval
	}
	timeout := opts.WaitTimeout
	if timeout <= 0 {
		timeout = defaultWaitTimeout
	}
	deadline := time.Now().Add(timeout)
	for len(pending) > 0 {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			for _, i := range pending {
				analyzed[i].Err = fmt.Sprintf("analysis still %q after %s wait timeout", analyzed[i].Resp.Status, timeout)
				analyzed[i].Resp = nil
			}
			return analyzed
		}
		fmt.Fprintf(progress, "nullify deps analyze: waiting for %d of %d analyses (%s left)\n",
			len(pending), len(deps), remaining.Round(time.Second))
		select {
		case <-ctx.Done():
			for _, i := range pending {
				analyzed[i].Err = ctx.Err().Error()
				analyzed[i].Resp = nil
			}
			return analyzed
		case <-time.After(min(interval, remaining)):
		}

		var still []int
		for _, i := range pending {
			resp, err := postSCPMAnalyze(ctx, client, provider, requests[i])
			if err != nil {
				analyzed[i].Err = err.Error()
				analyzed[i].Resp = nil
				fmt.Fprintf(progress, "  %s/%s@%s: analyze failed: %v\n", deps[i].Ecosystem, deps[i].Name, deps[i].Version, err)
				continue
			}
			analyzed[i].Resp = resp
			if !isTerminal(resp) {
				still = append(still, i)
			}
		}
		pending = still
	}
	return analyzed
}

// isTerminal reports whether an analyze response represents a finished
// job: a populated verdict, or a terminal status string. A cache hit alone
// is not enough, because the cached job may still be queued or running.
func isTerminal(resp *scpmAnalyzeResponse) bool {
	if resp.Verdict != "" {
		return true
	}
	return terminalStatuses[strings.ToLower(strings.TrimSpace(resp.Status))]
}

func postSCPMAnalyze(ctx context.Context, client *api.Client, provider ci.Provider, req scpmAnalyzeRequest) (*scpmAnalyzeResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	// The org parameters must be sent: the analyze route takes the tenant
	// from them for a user login, and only an API token carries its own.
	analyzeURL := client.DefaultParamsURL("/scpm/dependencies/analyze")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, analyzeURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if client.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+client.Token)
	}
	provider.EnrichHeader(httpReq.Header)

	httpClient := client.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("scpm %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out scpmAnalyzeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func renderResults(format string, analyzed []analyzedDep) error {
	switch format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(analyzed)
	case "text", "":
		for _, a := range analyzed {
			d := a.Dep
			prev := d.PreviousVersion
			if prev == "" {
				prev = "(new)"
			}
			if a.Resp == nil {
				fmt.Fprintf(os.Stdout, "  %s/%s  %s → %s  [error: %s]\n",
					d.Ecosystem, d.Name, prev, d.Version, a.Err)
				continue
			}
			verdict := string(a.Resp.Verdict)
			if verdict == "" {
				verdict = a.Resp.Status
			}
			fmt.Fprintf(os.Stdout, "  %s/%s  %s → %s  [%s]  job=%s\n",
				d.Ecosystem, d.Name, prev, d.Version, verdict, a.Resp.JobID)
		}
		return nil
	default:
		return fmt.Errorf("unknown --format %q", format)
	}
}

// --- small helpers ---

func resolveCommit(ctx context.Context, repoPath, ref string) (string, error) {
	if err := lib.ValidateGitRef(ref); err != nil {
		return "", err
	}

	cmd := exec.CommandContext(ctx, "git", "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	cmd.Dir = repoPath
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func short(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

type exitErr struct {
	Code int
	Msg  string
}

func (e exitErr) Error() string { return e.Msg }

func (e exitErr) ExitCode() int { return e.Code }

func exitError(code int, format string, args ...any) error {
	return exitErr{Code: code, Msg: fmt.Sprintf(format, args...)}
}
