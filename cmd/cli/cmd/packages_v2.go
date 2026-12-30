package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

type packageExplainOutput struct {
	Ecosystem       string                    `json:"ecosystem"`
	Name            string                    `json:"name"`
	Version         string                    `json:"version"`
	Verdict         string                    `json:"verdict"`
	Action          string                    `json:"action"`
	Rule            string                    `json:"rule,omitempty"`
	Reason          string                    `json:"reason,omitempty"`
	EnforcementTier pkgpolicy.EnforcementTier `json:"enforcementTier"`
	Overridable     bool                      `json:"overridable"`
	Requestable     bool                      `json:"requestable"`
	RetryAfter      *time.Time                `json:"retryAfter,omitempty"`
	OpenRequest     *pkgpolicy.OpenRequest    `json:"openRequest,omitempty"`
	RiskFacts       []string                  `json:"riskFacts,omitempty"`
}

func newPackagesExplainCommand() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "explain <ecosystem>:<name>[@version]",
		Short: "Explain the Developer firewall verdict for a package, risk facts, policy rule, and override eligibility",
		Example: `  nullify packages explain npm:lodash@4.17.21
  nullify packages explain pypi:requests@2.32.3 --json
  nullify packages explain brew:jq`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			spec := args[0]
			if len(args) == 2 {
				spec = args[0] + ":" + args[1]
			}
			pkg, err := pkgpolicy.ParseSpec(spec)
			if err != nil {
				return usageError("%w", err)
			}

			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			return runPackagesExplain(ctx, cmd.OutOrStdout(), client, pkg, asJSON)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the explanation as JSON")
	return cmd
}

func runPackagesExplain(ctx context.Context, out io.Writer, client *api.Client, pkg pkgpolicy.Package, asJSON bool) error {
	explainer := pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return client, nil }}
	decision, err := explainer.Explain(ctx, pkg.Ecosystem, pkg.Name, pkg.Version)
	if err != nil {
		return networkError("%w", err)
	}

	verdict := pkgpolicy.VerdictFromDecision(pkg, decision)
	tier := verdict.EnforcementTier
	allowLicenseOverride := verdict.Overridable
	if tier == "" {
		tier = pkgpolicy.TierHardBlock
		if settings, settingsErr := pkgpolicy.FetchPolicySettingsCached(ctx, client); settingsErr == nil {
			tier = settings.EnforcementTier.Normalized()
			allowLicenseOverride = settings.AllowLicenseOverride
		}
	}

	overridable := verdict.CanOverride(tier, allowLicenseOverride)
	var facts []string
	if verdict.Rule != "" {
		facts = append(facts, "Matched policy rule: "+chat.SafeLine(verdict.Rule))
	}
	if verdict.Reason != "" {
		facts = append(facts, chat.SafeLine(verdict.Reason))
	}
	if verdict.Problem != "" {
		facts = append(facts, chat.SafeLine(verdict.Problem))
	}
	if verdict.RetryAfter != nil {
		facts = append(facts, "Cooldown expires at "+verdict.RetryAfter.UTC().Format(time.RFC3339))
	}
	var restriction string
	if verdict.Status == pkgpolicy.StatusBlocked {
		if pkgpolicy.NonOverridableRule(verdict.Rule) {
			restriction = "Hard security rule: break-glass override is disabled for " + chat.SafeLine(verdict.Rule)
		} else if !pkgpolicy.CanOverrideRule(verdict.Rule, allowLicenseOverride) {
			restriction = "License override disabled: break-glass override is disabled for " + chat.SafeLine(verdict.Rule)
		}
	}
	if restriction != "" {
		facts = append(facts, restriction)
	}

	result := packageExplainOutput{
		Ecosystem:       decision.Ecosystem,
		Name:            decision.Name,
		Version:         decision.PackageVersion,
		Verdict:         string(verdict.Ruling()),
		Action:          verdict.Action,
		Rule:            verdict.Rule,
		Reason:          verdict.Reason,
		EnforcementTier: tier,
		Overridable:     overridable,
		Requestable:     verdict.Requestable,
		RetryAfter:      verdict.RetryAfter,
		OpenRequest:     verdict.OpenRequest,
		RiskFacts:       facts,
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	}

	fmt.Fprintf(out, "Package:          %s\n", pkgpolicy.PackageCoordinate(pkg))
	fmt.Fprintf(out, "Verdict:          %s (action: %s)\n", result.Verdict, chat.SafeLine(result.Action))
	fmt.Fprintf(out, "Enforcement Tier: %s\n", result.EnforcementTier)
	if result.Rule != "" {
		fmt.Fprintf(out, "Policy Rule:      %s\n", chat.SafeLine(result.Rule))
	}
	if result.Reason != "" {
		fmt.Fprintf(out, "Reason:           %s\n", chat.SafeLine(result.Reason))
	}
	fmt.Fprintf(out, "Overridable:      %t\n", result.Overridable)
	fmt.Fprintf(out, "Requestable:      %t\n", result.Requestable)
	if deadline := verdict.CooldownDeadline(); deadline != "" {
		fmt.Fprintf(out, "Check again at:   %s\n", deadline)
	}
	if verdict.Problem != "" {
		fmt.Fprintf(out, "Check incomplete: %s\n", chat.SafeLine(verdict.Problem))
	}
	if verdict.Rule == "malware" {
		fmt.Fprintln(out, "Next step:        Remove this version or update the dependency that requires it.")
	} else if restriction != "" {
		fmt.Fprintln(out, restriction)
	}
	if result.OpenRequest != nil {
		fmt.Fprintf(out, "Open Request:     %s (%s) %s\n", chat.SafeLine(result.OpenRequest.RequestID), chat.SafeLine(result.OpenRequest.State), chat.SafeLine(result.OpenRequest.URL))
	} else if result.Requestable && verdict.Status == pkgpolicy.StatusBlocked {
		fmt.Fprintf(out, "Request Command:  %s\n", pkgpolicy.ExceptionRequestHint(pkg))
	}
	return nil
}

func newPackagesRequestCommand() *cobra.Command {
	var reason string
	var days int
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "request <ecosystem>:<name>[@version]",
		Short: "Submit a package exception request to the security team",
		Example: `  nullify packages request npm:fresh-pkg@2.0.0 --reason "Needed for customer hotfix"
  nullify packages request pypi requests@2.32.3 --reason "Required for auth SDK" --days 30`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			spec := args[0]
			if len(args) == 2 {
				spec = args[0] + ":" + args[1]
			}
			pkg, err := pkgpolicy.ParseSpec(spec)
			if err != nil {
				return usageError("%w", err)
			}
			cleanReason, err := pkgpolicy.ValidateOverrideReason(reason)
			if err != nil {
				return usageError("provide --reason with a one-line justification (8-512 characters)")
			}
			if days < 0 || days > 365 {
				return usageError("--days must be between 0 and 365")
			}

			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			return runPackagesRequest(ctx, cmd.OutOrStdout(), client, pkg, cleanReason, days, asJSON)
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "Business justification for the exception request (min 8 characters)")
	cmd.Flags().IntVar(&days, "days", 0, "Requested exception duration in days (0 uses workspace default)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the response as JSON")
	return cmd
}

func runPackagesRequest(ctx context.Context, out io.Writer, client *api.Client, pkg pkgpolicy.Package, reason string, days int, asJSON bool) error {
	in := api.CreatePkgfirewallExceptionRequestsInput{
		Ecosystem: string(pkg.Ecosystem),
		Name:      pkg.Name,
		Reason:    &reason,
	}
	if pkg.Version != "" {
		ver := pkg.Version
		in.PackageVersion = &ver
	} else if pkg.Spec != "" {
		ver := pkg.Spec
		in.PackageVersion = &ver
	}
	if days > 0 {
		d := days
		in.Days = &d
	}
	resp, err := client.CreatePkgfirewallExceptionRequests(ctx, in)
	if err != nil {
		return networkError("cannot submit package exception request: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	req := resp.Request
	fmt.Fprintf(out, "Submitted package exception request %s (%s) for %s.\n",
		chat.SafeLine(req.ID), chat.SafeLine(req.State), pkgpolicy.PackageCoordinate(pkg))
	if note := requestField(req.DecisionNote); note != "" {
		fmt.Fprintf(out, "Decision note: %s\n", note)
	}
	if req.URL != "" {
		fmt.Fprintf(out, "Review URL: %s\n", chat.SafeLine(req.URL))
	}
	return nil
}

func newPackagesOverridesCommand() *cobra.Command {
	var limit int
	var jsonOut bool
	cmd := &cobra.Command{
		Use:     "overrides",
		Short:   "List recent package break-glass overrides",
		Example: `  nullify packages overrides --limit 20`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			if limit <= 0 || limit > 200 {
				return usageError("--limit must be between 1 and 200")
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			return runPackagesOverrides(ctx, cmd.OutOrStdout(), client, limit, asJSON)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "Maximum number of recent break-glass overrides to return")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write overrides as JSON")
	return cmd
}

func runPackagesOverrides(ctx context.Context, out io.Writer, client *api.Client, limit int, asJSON bool) error {
	events, err := pkgpolicy.ListOverrides(ctx, client, limit)
	if err != nil {
		return networkError("cannot list package overrides: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"overrides": events})
	}
	if len(events) == 0 {
		fmt.Fprintln(out, "No recent package break-glass overrides.")
		return nil
	}
	fmt.Fprintf(out, "%-20s  %-18s  %-28s  %-14s  %s\n", "TIMESTAMP", "ACTOR", "PACKAGE", "RULE", "REASON")
	for _, ev := range events {
		ts := "-"
		if !ev.CreatedAt.IsZero() {
			ts = ev.CreatedAt.UTC().Format(time.RFC3339)
		}
		actor := chat.SafeLine(strings.TrimSpace(ev.UserID))
		if actor == "" {
			actor = "-"
		}
		pkgLabel := chat.SafeLine(ev.Ecosystem + ":" + strings.TrimSpace(ev.Name))
		if ev.Version != "" {
			pkgLabel += "@" + chat.SafeLine(ev.Version)
		}
		rule := chat.SafeLine(ev.Rule)
		if rule == "" {
			rule = "-"
		}
		fmt.Fprintf(out, "%-20s  %-18s  %-28s  %-14s  %s\n",
			ts, actor, pkgLabel, rule, strings.TrimSpace(chat.SafeLine(ev.Reason)))
	}
	return nil
}

func authenticatedOrgAPIClient(ctx context.Context) (*api.Client, error) {
	signedIn, err := resolveCommandAuth(ctx)
	if err != nil {
		return nil, authError("sign in with 'nullify auth login' first: %w", err)
	}
	c, err := orgAPIClient(ctx, signedIn, signedIn.QueryParams)
	if err != nil {
		return nil, authError("cannot resolve organisation API client: %w", err)
	}
	return c, nil
}
