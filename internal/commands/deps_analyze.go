package commands

// RegisterDepsAnalyzeCommand wires `nullify deps analyze` — a hand-written
// CI-pipeline workflow that detects changed dependencies between two
// commits and reads the malware verdict of each from scpm's batch
// dependency query. The request is hand-rolled so it carries the CI
// provider headers.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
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

// Default polling cadence/cap for --wait. An analysis can still be queued
// or running when the command starts, so --wait looks the version up again
// until the index finishes it.
const (
	defaultWaitTimeout  = 5 * time.Minute
	defaultWaitInterval = 5 * time.Second
)

// batchQueryCap is the largest number of packages one batch query accepts.
const batchQueryCap = 1000

const (
	// analysisComplete is the status of a version the index finished analysing.
	analysisComplete = "complete"
	// analysisNone is the status of a version the index looked up and never analysed.
	analysisNone = "none"
)

// pendingStatuses are the statuses of a version the index is still
// analysing, so a later lookup can return a verdict. "none" (indexed, never
// analysed) and "unknown" (never indexed) do not change while the command
// waits, so --wait does not look them up again.
var pendingStatuses = map[string]bool{"queued": true, "tier2_running": true}

// RegisterDepsAnalyzeCommand attaches `deps analyze` to the given
// parent command. It takes the host and credentials from api.Client,
// as every other nullify command does.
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
		Short: "Detect changed dependencies and gate on their malware verdicts",
		Long: `Gate on the malware verdicts of dependencies that changed between two commits.

Detects the current CI/CD platform, computes the dependency diff
between --base (default: CI-provided target branch) and --head (default
HEAD), and looks up the malware verdict and known vulnerabilities of each
new or bumped dep in the Nullify dependency index, in batches of up to
1000.

By default the command reports the verdicts the index has now. A version
the index is still analysing has no verdict yet: pass --wait to look those
up again together until all of them finish or --wait-timeout ends; a
progress line goes to stderr on each poll. A version the index has not
analysed is reported without a verdict; waiting does not change it.

The diff runs from the merge base of --base and --head, so changes that
reached the base branch after the branch point are not counted. A
package.json whose lockfile did not change is read too: each new or
changed range is looked up at the version it starts at, and a range with
no single version (such as "*" or a git URL) has no verdict.

The gate never passes a dependency without a verdict. A version that is
still being analysed, that the index has not analysed, or whose verdict is
inconclusive makes the run exit 1, unless a malicious or suspicious
verdict elsewhere fails it first. A benign version with a known
vulnerability counts as vulnerable. To report without gating, pass
--fail-on=none.

A self-hosted installation has no malware analysis of packages. There the
gate decides on known malicious packages and on advisories, and says so once.
Such a version is reported as not_analysed, never as benign, and passes the
gate. When the advisories could not be checked, the version has no verdict
and the run exits 1.

Exit codes:
  0  no concerning findings (or --fail-on=none)
  10 vulnerable dependency detected
  20 suspicious malware signal
  30 confirmed (or unrecognised) malicious verdict
  2  invalid invocation
  1  transient failure / incomplete analysis: at least one dependency
     has no verdict (--wait helps only versions the index is still
     analysing; a version it has not analysed has no verdict yet)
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
				BaseRef:      baseRef,
				HeadRef:      headRef,
				RepoPath:     repoPath,
				Wait:         wait,
				WaitTimeout:  waitTimeout,
				WaitInterval: waitInterval,
				FailOn:       failOn,
				OutputFormat: outputFormat,
			})
		},
	}

	analyzeCmd.Flags().StringVar(&baseRef, "base", "", "Base commit SHA or ref; defaults to the CI-provided target branch")
	analyzeCmd.Flags().StringVar(&headRef, "head", "HEAD", "Head commit SHA or ref")
	analyzeCmd.Flags().StringVar(&repoPath, "repo", ".", "Path to the git repository")
	analyzeCmd.Flags().BoolVar(&wait, "wait", false, "Block until the index finishes every analysis that is still running")
	analyzeCmd.Flags().DurationVar(&waitTimeout, "wait-timeout", defaultWaitTimeout, "With --wait, stop polling after this long in total")
	analyzeCmd.Flags().DurationVar(&waitInterval, "wait-interval", defaultWaitInterval, "With --wait, delay between poll attempts")
	analyzeCmd.Flags().StringVar(&failOn, "fail-on", "malicious", "Exit non-zero when any finding of this severity or worse: vulnerable|suspicious|malicious|none")
	analyzeCmd.Flags().StringVar(&outputFormat, "format", "text", "Output format: text|json")
	analyzeCmd.Flags().StringVar(&idempotencySeed, "idempotency-seed", "", "Ignored: the command no longer starts analysis jobs")
	_ = analyzeCmd.Flags().MarkDeprecated("idempotency-seed", "the command reads verdicts and no longer starts analysis jobs, so it sends no idempotency key")
	depsCmd.AddCommand(analyzeCmd)
}

type depsAnalyzeOpts struct {
	BaseRef      string
	HeadRef      string
	RepoPath     string
	Wait         bool
	WaitTimeout  time.Duration
	WaitInterval time.Duration
	FailOn       string
	OutputFormat string
}

// depVerdict is what the dependency index reports for one dependency
// version: its analysis status, the verdict the gate reads, and whether the
// Nullify that answered has malware analysis of packages.
type depVerdict struct {
	Status            string  `json:"status"`
	Verdict           Verdict `json:"verdict,omitempty"`
	AnalysisAvailable bool    `json:"analysisAvailable"`
}

// analyzedDep pairs an actionable dependency with the outcome of its
// lookup. One entry exists per actionable dep — including failures
// (Resp nil, Err set) — so rendering and gating never rely on two
// index-aligned slices staying in sync.
type analyzedDep struct {
	Dep  scan.ChangedDep `json:"dep"`
	Resp *depVerdict     `json:"resp,omitempty"`
	Err  string          `json:"error,omitempty"`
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
	if slices.ContainsFunc(analyzed, func(a analyzedDep) bool { return a.Resp != nil && !a.Resp.AnalysisAvailable }) {
		fmt.Fprintln(os.Stderr, "nullify deps analyze: Malware analysis is not available on this installation. Checked: known malicious packages and advisories.")
	}

	if err := renderResults(opts.OutputFormat, analyzed); err != nil {
		return exitError(exitTransientFailure, "render: %v", err)
	}
	return depsGateResult(analyzed, opts.FailOn)
}

// errNoSingleVersion reports a manifest range that names no single version to analyse.
const errNoSingleVersion = "the manifest names a range with no single version, so it cannot be analysed; update the lockfile"

// analyzeDeps looks up the verdict of every dependency in batch queries and, when --wait is set, looks up again
// every version the index is still analysing until all of them finish or one overall wait timeout ends. Progress
// lines go to progress.
func analyzeDeps(
	ctx context.Context,
	client *api.Client,
	provider ci.Provider,
	deps []scan.ChangedDep,
	opts depsAnalyzeOpts,
	progress io.Writer,
) []analyzedDep {
	analyzed := make([]analyzedDep, len(deps))
	var lookup []int
	for i, d := range deps {
		analyzed[i] = analyzedDep{Dep: d}
		if d.Version == "" {
			analyzed[i].Err = errNoSingleVersion
			fmt.Fprintf(progress, "  %s/%s (%s): %s\n", d.Ecosystem, d.Name, d.File, errNoSingleVersion)
			continue
		}
		lookup = append(lookup, i)
	}

	pending := lookUpVerdicts(ctx, client, provider, analyzed, lookup, progress)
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

		pending = lookUpVerdicts(ctx, client, provider, analyzed, pending, progress)
	}
	return analyzed
}

// lookUpVerdicts queries the verdicts of analyzed[i] for every i in indexes, in batches of batchQueryCap, and sets
// Resp or Err on each. It returns the indexes whose analysis is still running.
func lookUpVerdicts(
	ctx context.Context,
	client *api.Client,
	provider ci.Provider,
	analyzed []analyzedDep,
	indexes []int,
	progress io.Writer,
) []int {
	var pending []int
	for batch := range slices.Chunk(indexes, batchQueryCap) {
		packages := make([]models.EndpointsBatchQueryDependencyPackage, len(batch))
		for j, i := range batch {
			d := analyzed[i].Dep
			packages[j] = models.EndpointsBatchQueryDependencyPackage{Ecosystem: string(d.Ecosystem), Name: d.Name, Version: d.Version}
		}

		results, analysisAvailable, err := postSCPMBatchQuery(ctx, client, provider, packages)
		if err == nil && len(results) != len(batch) {
			err = fmt.Errorf("the dependency query returned %d results for %d packages", len(results), len(batch))
		}
		for j, i := range batch {
			d := analyzed[i].Dep
			if err == nil && !sameDependency(packages[j], results[j]) {
				err = fmt.Errorf("the dependency query answered for another package than %s/%s@%s", d.Ecosystem, d.Name, d.Version)
			}
			if err != nil {
				analyzed[i].Resp = nil
				analyzed[i].Err = err.Error()
				fmt.Fprintf(progress, "  %s/%s@%s: lookup failed: %v\n", d.Ecosystem, d.Name, d.Version, err)
				continue
			}
			analyzed[i].Err = ""
			analyzed[i].Resp = verdictFromResult(results[j], analysisAvailable)
			if isPending(analyzed[i].Resp) {
				pending = append(pending, i)
			}
		}
	}
	return pending
}

func sameDependency(p models.EndpointsBatchQueryDependencyPackage, r models.EndpointsBatchQueryDependencyResult) bool {
	return r.Ecosystem != nil && strings.EqualFold(*r.Ecosystem, p.Ecosystem) &&
		r.Name != nil && *r.Name == p.Name &&
		r.Version != nil && *r.Version == p.Version
}

// verdictFromResult reads the gate verdict from a batch query row. A malware
// flag on the row or on one of its vulnerabilities is malicious; a benign
// verdict on a version with known vulnerabilities is vulnerable; a complete
// analysis that names no verdict and flags no malware is benign. Without
// malware analysis, a version whose advisories were checked is not analysed,
// or vulnerable.
func verdictFromResult(r models.EndpointsBatchQueryDependencyResult, analysisAvailable bool) *depVerdict {
	out := &depVerdict{AnalysisAvailable: analysisAvailable}
	if r.AnalysisStatus != nil {
		out.Status = *r.AnalysisStatus
	}
	if r.MalwareVerdict != nil {
		out.Verdict = Verdict(*r.MalwareVerdict)
	}

	malware := r.IsMalicious != nil && *r.IsMalicious
	for _, v := range r.Vulnerabilities {
		if v.IsMalware != nil && *v.IsMalware {
			malware = true
		}
	}

	advisoriesChecked := out.Status == analysisNone && (r.AdvisoriesUnavailable == nil || !*r.AdvisoriesUnavailable)
	switch {
	case malware && verdictRank(out.Verdict) < verdictRank(VerdictMalicious):
		out.Verdict = VerdictMalicious
	case out.Verdict == "" && out.Status == analysisComplete:
		out.Verdict = VerdictBenign
	case out.Verdict == "" && !analysisAvailable && advisoriesChecked:
		out.Verdict = VerdictNotAnalysed
	}
	if (out.Verdict == VerdictBenign || out.Verdict == VerdictNotAnalysed) && len(r.Vulnerabilities) > 0 {
		out.Verdict = VerdictVulnerable
	}
	return out
}

// isPending reports whether the index is still analysing the version, so a
// later lookup can return a verdict.
func isPending(v *depVerdict) bool {
	return v.Verdict == "" && pendingStatuses[strings.ToLower(strings.TrimSpace(v.Status))]
}

// postSCPMBatchQuery returns one row for each package, and whether the Nullify
// that answered has malware analysis of packages. A server that does not say
// has it.
func postSCPMBatchQuery(
	ctx context.Context,
	client *api.Client,
	provider ci.Provider,
	packages []models.EndpointsBatchQueryDependencyPackage,
) (results []models.EndpointsBatchQueryDependencyResult, analysisAvailable bool, err error) {
	body, err := json.Marshal(models.EndpointsBatchQueryDependenciesInput{Packages: packages})
	if err != nil {
		return nil, false, err
	}
	// The org parameters must be sent: the route takes the tenant from them
	// for a user login, and only an API token carries its own.
	queryURL := client.DefaultParamsURL("/scpm/dependencies/query/batch")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, queryURL, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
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
		return nil, false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, false, fmt.Errorf("scpm %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out struct {
		models.EndpointsBatchQueryDependenciesOutput
		PackageAnalysisAvailable *bool `json:"packageAnalysisAvailable"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, false, err
	}
	return out.Results, out.PackageAnalysisAvailable == nil || *out.PackageAnalysisAvailable, nil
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
			fmt.Fprintf(os.Stdout, "  %s/%s  %s → %s  [%s]\n",
				d.Ecosystem, d.Name, prev, d.Version, verdict)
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
