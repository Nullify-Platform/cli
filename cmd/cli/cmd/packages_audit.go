package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

type packagesAuditSummary struct {
	Lockfiles  int `json:"lockfiles"`
	Packages   int `json:"packages"`
	Allowed    int `json:"allowed"`
	Blocked    int `json:"blocked"`
	Warned     int `json:"warned"`
	Unchecked  int `json:"unchecked"`
	NotCovered int `json:"notCovered"`
}

type packagesAuditLockfile struct {
	Path       string `json:"path"`
	Packages   int    `json:"packages"`
	Allowed    int    `json:"allowed"`
	Blocked    int    `json:"blocked"`
	Warned     int    `json:"warned"`
	Unchecked  int    `json:"unchecked"`
	NotCovered int    `json:"notCovered"`
	Error      string `json:"error,omitempty"`
}

type packagesAuditFinding struct {
	Lockfile    string           `json:"lockfile"`
	Ecosystem   string           `json:"ecosystem"`
	Name        string           `json:"name"`
	Version     string           `json:"version"`
	Verdict     pkgpolicy.Ruling `json:"verdict"`
	Action      string           `json:"action,omitempty"`
	Rule        string           `json:"rule,omitempty"`
	Reason      string           `json:"reason,omitempty"`
	Requestable bool             `json:"requestable,omitempty"`
	RequestHint string           `json:"requestHint,omitempty"`
}

type packagesAuditOutput struct {
	SchemaVersion int                     `json:"schemaVersion"`
	Verdict       pkgpolicy.Ruling        `json:"verdict"`
	Directory     string                  `json:"directory,omitempty"`
	Summary       packagesAuditSummary    `json:"summary"`
	Lockfiles     []packagesAuditLockfile `json:"lockfiles"`
	Findings      []packagesAuditFinding  `json:"findings"`
}

func newPackagesAuditCommand() *cobra.Command {
	var (
		lockfiles []string
		failOn    string
		jsonOut   bool
	)
	cmd := &cobra.Command{
		Use:   "audit [dir]",
		Short: "Audit repository lockfiles against your organisation's package firewall policy",
		Long: `Discovers and parses supported lockfiles (package-lock.json, pnpm-lock.yaml, yarn.lock,
uv.lock, poetry.lock, go.mod, Cargo.lock, Gemfile.lock) in the target directory and evaluates
every pinned dependency against your organisation's package policy.`,
		Example: `  nullify packages audit
  nullify packages audit ./services/api
  nullify packages audit --lockfile package-lock.json --lockfile go.mod --fail-on warn
  nullify packages audit --json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(cmd.Context())
			defer stop()

			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			failLevel := strings.ToLower(strings.TrimSpace(failOn))
			if failLevel == "" {
				failLevel = "deny"
			}
			if failLevel != "deny" && failLevel != "warn" {
				return usageError("invalid --fail-on %q: choose deny or warn", failOn)
			}

			asJSON := jsonOut || (cmd.Flags().Changed("output") && outputFmt == "json")
			if cmd.Flags().Changed("output") && outputFmt != "json" && outputFmt != "text" && outputFmt != "table" {
				return usageError("nullify packages audit writes text or json, not %q", outputFmt)
			}

			checker := newPackageChecker(ctx, cmd.ErrOrStderr(), 0)
			return runPackagesAudit(ctx, cmd.OutOrStdout(), checker, dir, lockfiles, failLevel, asJSON)
		},
	}
	cmd.Flags().StringArrayVar(&lockfiles, "lockfile", nil, "Specific lockfile path to audit (repeatable; skips directory discovery)")
	cmd.Flags().StringVar(&failOn, "fail-on", "deny", "Exit non-zero on findings at or above this level: deny or warn")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the audit report as JSON")
	return cmd
}

type auditPkgKey struct {
	eco     pkgpolicy.Ecosystem
	name    string
	version string
	spec    string
	problem string
}

func makeAuditPkgKey(p pkgpolicy.Package) auditPkgKey {
	return auditPkgKey{
		eco:     p.Ecosystem,
		name:    p.Name,
		version: p.Version,
		spec:    p.Spec,
		problem: p.Problem,
	}
}

func runPackagesAudit(
	ctx context.Context,
	out io.Writer,
	checker *pkgpolicy.Checker,
	dir string,
	explicitLockfiles []string,
	failOn string,
	asJSON bool,
) error {
	var paths []string
	if len(explicitLockfiles) > 0 {
		for _, p := range explicitLockfiles {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			if !pkgpolicy.IsLockfile(trimmed) {
				return usageError("unsupported lockfile %q", trimmed)
			}
			paths = append(paths, filepath.Clean(trimmed))
		}
	} else {
		discovered, err := pkgpolicy.DiscoverLockfiles(dir)
		if err != nil {
			return usageError("discover lockfiles in %q: %w", dir, err)
		}
		paths = discovered
	}

	if len(paths) == 0 {
		empty := packagesAuditOutput{
			SchemaVersion: pkgpolicy.SchemaVersion,
			Verdict:       pkgpolicy.RulingAllow,
			Directory:     dir,
			Lockfiles:     []packagesAuditLockfile{},
			Findings:      []packagesAuditFinding{},
		}
		if asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(empty)
		}
		fmt.Fprintf(out, "No supported lockfiles found in %s.\n", chat.SafeLine(dir))
		return nil
	}

	type parsedLockfile struct {
		path string
		pkgs []pkgpolicy.Package
		err  error
	}
	parsed := make([]parsedLockfile, 0, len(paths))
	var allPkgs []pkgpolicy.Package
	for _, p := range paths {
		pkgs, err := pkgpolicy.ParseLockfileFile(p)
		parsed = append(parsed, parsedLockfile{path: p, pkgs: pkgs, err: err})
		if err == nil {
			allPkgs = append(allPkgs, pkgs...)
		}
	}

	report := checker.CheckBatch(ctx, allPkgs)
	verdictByPkg := make(map[auditPkgKey]pkgpolicy.Verdict, len(report.Verdicts))
	for _, v := range report.Verdicts {
		verdictByPkg[makeAuditPkgKey(v.Package)] = v
	}

	output := packagesAuditOutput{
		SchemaVersion: pkgpolicy.SchemaVersion,
		Verdict:       pkgpolicy.RulingAllow,
		Directory:     dir,
		Lockfiles:     make([]packagesAuditLockfile, 0, len(parsed)),
		Findings:      []packagesAuditFinding{},
	}

	hasDeny := false
	hasWarn := false

	for _, lf := range parsed {
		displayPath := lf.path
		if rel, err := filepath.Rel(dir, lf.path); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			displayPath = filepath.ToSlash(rel)
		}
		lfSummary := packagesAuditLockfile{
			Path:     displayPath,
			Packages: len(lf.pkgs),
		}
		if lf.err != nil {
			lfSummary.Error = lf.err.Error()
			lfSummary.Unchecked++
			output.Summary.Unchecked++
			hasWarn = true
			output.Lockfiles = append(output.Lockfiles, lfSummary)
			continue
		}

		for _, pkg := range lf.pkgs {
			v, ok := verdictByPkg[makeAuditPkgKey(pkg)]
			if !ok {
				lfSummary.Unchecked++
				output.Summary.Unchecked++
				hasWarn = true
				continue
			}
			switch v.Status {
			case pkgpolicy.StatusAllowed:
				lfSummary.Allowed++
				output.Summary.Allowed++
			case pkgpolicy.StatusNotCovered:
				lfSummary.NotCovered++
				output.Summary.NotCovered++
			case pkgpolicy.StatusNoPolicy:
				lfSummary.Warned++
				output.Summary.Warned++
				hasWarn = true
			case pkgpolicy.StatusBlocked:
				if v.Action == "warn" || v.Action == "audit" || v.EnforcementTier == pkgpolicy.TierWarn || v.EnforcementTier == pkgpolicy.TierAudit {
					lfSummary.Warned++
					output.Summary.Warned++
					hasWarn = true
					output.Findings = append(output.Findings, buildAuditFinding(displayPath, pkg, v, pkgpolicy.RulingWarn))
				} else {
					lfSummary.Blocked++
					output.Summary.Blocked++
					hasDeny = true
					output.Findings = append(output.Findings, buildAuditFinding(displayPath, pkg, v, pkgpolicy.RulingDeny))
				}
			default:
				lfSummary.Unchecked++
				output.Summary.Unchecked++
				hasWarn = true
				output.Findings = append(output.Findings, buildAuditFinding(displayPath, pkg, v, pkgpolicy.RulingUnknown))
			}
		}
		output.Summary.Packages += lfSummary.Packages
		output.Lockfiles = append(output.Lockfiles, lfSummary)
	}
	output.Summary.Lockfiles = len(output.Lockfiles)

	switch {
	case hasDeny:
		output.Verdict = pkgpolicy.RulingDeny
	case hasWarn:
		output.Verdict = pkgpolicy.RulingWarn
	default:
		output.Verdict = pkgpolicy.RulingAllow
	}

	sort.SliceStable(output.Findings, func(i, j int) bool {
		ri, rj := auditVerdictRank(output.Findings[i].Verdict), auditVerdictRank(output.Findings[j].Verdict)
		if ri != rj {
			return ri > rj
		}
		if output.Findings[i].Lockfile != output.Findings[j].Lockfile {
			return output.Findings[i].Lockfile < output.Findings[j].Lockfile
		}
		return output.Findings[i].Name < output.Findings[j].Name
	})

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(output); err != nil {
			return err
		}
	} else {
		if err := renderPackagesAuditText(out, output); err != nil {
			return err
		}
	}

	if hasDeny {
		return withExitCode(ExitFindings, errors.New("package audit found blocked packages"))
	}
	if failOn == "warn" && hasWarn {
		return withExitCode(ExitFindings, errors.New("package audit found warnings or unchecked packages"))
	}
	return nil
}

func auditVerdictRank(r pkgpolicy.Ruling) int {
	switch r {
	case pkgpolicy.RulingDeny:
		return 3
	case pkgpolicy.RulingUnknown:
		return 2
	case pkgpolicy.RulingWarn:
		return 1
	default:
		return 0
	}
}

func buildAuditFinding(lockfile string, pkg pkgpolicy.Package, v pkgpolicy.Verdict, ruling pkgpolicy.Ruling) packagesAuditFinding {
	reason := strings.TrimSpace(v.Reason)
	if reason == "" {
		reason = strings.TrimSpace(v.Problem)
	}
	ver := pkg.Version
	if ver == "" {
		ver = pkg.Spec
	}
	f := packagesAuditFinding{
		Lockfile:    lockfile,
		Ecosystem:   string(pkg.Ecosystem),
		Name:        pkg.Name,
		Version:     ver,
		Verdict:     ruling,
		Action:      v.Action,
		Rule:        v.Rule,
		Reason:      reason,
		Requestable: v.Requestable,
	}
	if ruling == pkgpolicy.RulingDeny && (v.Requestable || !pkgpolicy.NonOverridableRule(v.Rule)) {
		f.RequestHint = pkgpolicy.ExceptionRequestHint(pkg)
	}
	return f
}

func renderPackagesAuditText(out io.Writer, res packagesAuditOutput) error {
	fmt.Fprintf(out, "Package Firewall Audit (%d lockfile(s), %d package(s)): %d allowed, %d blocked, %d warned, %d unchecked\n\n",
		res.Summary.Lockfiles, res.Summary.Packages, res.Summary.Allowed, res.Summary.Blocked, res.Summary.Warned, res.Summary.Unchecked)

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "LOCKFILE\tPACKAGES\tALLOWED\tBLOCKED\tWARNED\tUNCHECKED")
	for _, lf := range res.Lockfiles {
		if lf.Error != "" {
			fmt.Fprintf(tw, "%s\t0\t0\t0\t0\t1 (%s)\n", chat.SafeLine(lf.Path), chat.SafeLine(lf.Error))
			continue
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\n",
			chat.SafeLine(lf.Path), lf.Packages, lf.Allowed, lf.Blocked, lf.Warned, lf.Unchecked)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(res.Findings) == 0 {
		fmt.Fprintln(out, "\nAll checked lockfile packages are allowed.")
		return nil
	}

	fmt.Fprintln(out)
	ftw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(ftw, "LOCKFILE\tVERDICT\tPACKAGE\tRULE\tREASON")
	for _, f := range res.Findings {
		pkgLabel := chat.SafeLine(f.Ecosystem + ":" + f.Name)
		if f.Version != "" {
			pkgLabel += "@" + chat.SafeLine(f.Version)
		}
		rule := chat.SafeLine(f.Rule)
		if rule == "" {
			rule = "-"
		}
		fmt.Fprintf(ftw, "%s\t%s\t%s\t%s\t%s\n",
			chat.SafeLine(f.Lockfile), f.Verdict, pkgLabel, rule, chat.SafeLine(f.Reason))
	}
	if err := ftw.Flush(); err != nil {
		return err
	}

	var hints []string
	seenHints := make(map[string]bool)
	for _, f := range res.Findings {
		if f.RequestHint != "" && !seenHints[f.RequestHint] {
			seenHints[f.RequestHint] = true
			hints = append(hints, f.RequestHint)
		}
	}
	if len(hints) > 0 {
		fmt.Fprintln(out, "\nTo request an exception for blocked packages:")
		for _, hint := range hints {
			fmt.Fprintf(out, "  %s\n", hint)
		}
	}
	return nil
}
