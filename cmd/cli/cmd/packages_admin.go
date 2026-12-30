package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

type packagePolicyView struct {
	PolicyRevision         int64                                 `json:"policyRevision"`
	EnforcementTier        pkgpolicy.EnforcementTier             `json:"enforcementTier"`
	GatewayHost            string                                `json:"gatewayHost,omitempty"`
	AllowlistOnly          bool                                  `json:"allowlistOnly"`
	AllowLicenseOverride   bool                                  `json:"allowLicenseOverride"`
	OverrideNotifySecurity bool                                  `json:"overrideNotifySecurity"`
	VulnBlockSeverity      string                                `json:"vulnBlockSeverity,omitempty"`
	Suspicious             string                                `json:"suspicious,omitempty"`
	UpdatedAt              string                                `json:"updatedAt,omitempty"`
	UpdatedBy              string                                `json:"updatedBy,omitempty"`
	Ecosystems             map[string]packagePolicyEcosystemView `json:"ecosystems,omitempty"`
}

type packagePolicyEcosystemView struct {
	Enabled         bool   `json:"enabled"`
	EnforcementTier string `json:"enforcementTier,omitempty"`
}

func newPackagesPolicyCommand() *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:     "policy",
		Short:   "View the active package policy and enabled ecosystems",
		Example: "  nullify packages policy\n  nullify packages policy --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			return runPackagesPolicy(ctx, cmd.OutOrStdout(), client, asJSON)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the policy as JSON")
	return cmd
}

func runPackagesPolicy(ctx context.Context, out io.Writer, client *api.Client, asJSON bool) error {
	polOut, err := client.ListPkgfirewallPolicy(ctx, api.ListPkgfirewallPolicyInput{})
	if err != nil {
		return networkError("cannot fetch package policy: %w", err)
	}

	tier, ok := pkgpolicy.ParseEnforcementTier(polOut.Policy.EnforcementTier)
	if !ok {
		tier = pkgpolicy.TierHardBlock
	}
	allowLicenseOverride := polOut.Policy.AllowLicenseOverride != nil && *polOut.Policy.AllowLicenseOverride
	overrideNotify := true
	if polOut.Policy.OverrideNotifySecurity != nil {
		overrideNotify = *polOut.Policy.OverrideNotifySecurity
	}
	view := packagePolicyView{
		PolicyRevision:         polOut.PolicyRevision,
		EnforcementTier:        tier,
		Suspicious:             polOut.Policy.Suspicious,
		AllowLicenseOverride:   allowLicenseOverride,
		OverrideNotifySecurity: overrideNotify,
		Ecosystems:             make(map[string]packagePolicyEcosystemView, len(polOut.Policy.Ecosystems)),
	}
	if view.PolicyRevision == 0 {
		view.PolicyRevision = polOut.Revision
	}
	if polOut.GatewayHost != nil {
		view.GatewayHost = *polOut.GatewayHost
	}
	if polOut.Policy.AllowlistOnly != nil {
		view.AllowlistOnly = *polOut.Policy.AllowlistOnly
	}
	if polOut.Policy.VulnBlockSeverity != nil {
		view.VulnBlockSeverity = *polOut.Policy.VulnBlockSeverity
	}
	if polOut.UpdatedAt != nil {
		view.UpdatedAt = *polOut.UpdatedAt
	}
	if polOut.UpdatedBy != nil {
		view.UpdatedBy = *polOut.UpdatedBy
	}
	for eco, cfg := range polOut.Policy.Ecosystems {
		ev := packagePolicyEcosystemView{
			Enabled: eco != "go" && eco != "cargo" && eco != "gem" && eco != "brew",
		}
		if cfg.Enabled != nil {
			ev.Enabled = *cfg.Enabled
		}
		if cfg.EnforcementTier != nil {
			ev.EnforcementTier = *cfg.EnforcementTier
		}
		view.Ecosystems[eco] = ev
	}

	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
	}

	fmt.Fprintf(out, "Policy Revision:        %d\n", view.PolicyRevision)
	fmt.Fprintf(out, "Enforcement Tier:       %s\n", view.EnforcementTier)
	if view.GatewayHost != "" {
		fmt.Fprintf(out, "Gateway Host:           %s\n", chat.SafeLine(view.GatewayHost))
	}
	if view.VulnBlockSeverity != "" {
		fmt.Fprintf(out, "Vuln Block Severity:    %s\n", chat.SafeLine(view.VulnBlockSeverity))
	}
	fmt.Fprintf(out, "Allowlist Only:         %t\n", view.AllowlistOnly)
	fmt.Fprintf(out, "Allow License Override: %t\n", view.AllowLicenseOverride)
	fmt.Fprintf(out, "Override Notify:        %t\n", view.OverrideNotifySecurity)
	if view.UpdatedAt != "" {
		fmt.Fprintf(out, "Updated At:             %s\n", chat.SafeLine(view.UpdatedAt))
	}
	if view.UpdatedBy != "" {
		fmt.Fprintf(out, "Updated By:             %s\n", chat.SafeLine(view.UpdatedBy))
	}
	if len(view.Ecosystems) > 0 {
		fmt.Fprintln(out, "\nEcosystems:")
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ECOSYSTEM\tENABLED\tENFORCEMENT TIER")
		for _, eco := range slices.Sorted(maps.Keys(view.Ecosystems)) {
			cfg := view.Ecosystems[eco]
			ecoTier := cfg.EnforcementTier
			if ecoTier == "" {
				ecoTier = "-"
			}
			fmt.Fprintf(tw, "%s\t%t\t%s\n", chat.SafeLine(eco), cfg.Enabled, chat.SafeLine(ecoTier))
		}
		_ = tw.Flush()
	}
	return nil
}

func newPackagesExceptionsCommand() *cobra.Command {
	var (
		state   string
		limit   int
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:     "exceptions",
		Short:   "List package exceptions",
		Example: "  nullify packages exceptions\n  nullify packages exceptions --state active --json",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			if limit <= 0 || limit > 200 {
				return usageError("--limit must be between 1 and 200")
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			return runPackagesExceptions(ctx, cmd.OutOrStdout(), client, state, limit, asJSON)
		},
	}
	cmd.Flags().StringVar(&state, "state", "active", "Filter exceptions by state (active, expired, revoked, or all)")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of exceptions to return (1-200)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write exceptions as JSON")
	return cmd
}

func runPackagesExceptions(ctx context.Context, out io.Writer, client *api.Client, state string, limit int, asJSON bool) error {
	lim := int32(limit)
	in := api.ListPkgfirewallExceptionsInput{Limit: &lim}
	if s := strings.TrimSpace(state); s != "" && !strings.EqualFold(s, "all") {
		in.State = &s
	}
	resp, err := client.ListPkgfirewallExceptions(ctx, in)
	if err != nil {
		return networkError("cannot list package exceptions: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	if len(resp.Exceptions) == 0 {
		fmt.Fprintln(out, "No package exceptions found.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATE\tKIND\tPACKAGE\tSCOPE\tEXPIRES\tREASON")
	for _, ex := range resp.Exceptions {
		pkgLabel := ex.Ecosystem + ":" + ex.Name
		if ex.VersionSpec != nil && *ex.VersionSpec != "" {
			pkgLabel += "@" + *ex.VersionSpec
		}
		scope := ex.ScopeKind
		if ex.ScopeValue != nil && *ex.ScopeValue != "" {
			scope += ":" + *ex.ScopeValue
		}
		reason := "-"
		if ex.Reason != nil && strings.TrimSpace(*ex.Reason) != "" {
			reason = strings.TrimSpace(*ex.Reason)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			chat.SafeLine(ex.ID),
			chat.SafeLine(ex.State),
			chat.SafeLine(ex.Kind),
			chat.SafeLine(pkgLabel),
			chat.SafeLine(scope),
			chat.SafeLine(ex.ExpiresAt),
			chat.SafeLine(reason),
		)
	}
	return tw.Flush()
}

func newPackagesRequestsCommand() *cobra.Command {
	var (
		state   string
		limit   int
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:     "requests",
		Short:   "List, approve, or deny package exception requests",
		Example: "  nullify packages requests\n  nullify packages requests approve req_123 --days 30 --note \"Approved for release\"\n  nullify packages requests deny req_123 --note \"Use approved alternative\"",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			if limit <= 0 || limit > 200 {
				return usageError("--limit must be between 1 and 200")
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			return runPackagesRequestsList(ctx, cmd.OutOrStdout(), client, state, limit, asJSON)
		},
	}
	cmd.Flags().StringVar(&state, "state", "pending", "Filter requests by state (pending, approved, auto_approved, denied, withdrawn, expired, or all)")
	cmd.Flags().IntVar(&limit, "limit", 50, "Maximum number of exception requests to return (1-200)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write requests as JSON")

	cmd.AddCommand(
		newPackagesRequestsApproveCommand(),
		newPackagesRequestsDenyCommand(),
	)
	return cmd
}

func runPackagesRequestsList(ctx context.Context, out io.Writer, client *api.Client, state string, limit int, asJSON bool) error {
	lim := int32(limit)
	in := api.ListPkgfirewallExceptionRequestsInput{Limit: &lim}
	if s := strings.TrimSpace(state); s != "" && !strings.EqualFold(s, "all") {
		in.State = &s
	}
	resp, err := client.ListPkgfirewallExceptionRequests(ctx, in)
	if err != nil {
		return networkError("cannot list package exception requests: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	if len(resp.Requests) == 0 {
		if state == "pending" {
			_, err = fmt.Fprintln(out, "No pending requests. Run 'nullify packages requests --state all' to see past decisions.")
		} else {
			_, err = fmt.Fprintln(out, "No package exception requests found.")
		}
		return err
	}

	var text strings.Builder
	for i, req := range resp.Requests {
		if i > 0 {
			text.WriteByte('\n')
		}
		pkg := req.Ecosystem + ":" + req.Name
		if version := requestField(req.VersionSpec); version != "" {
			pkg += "@" + strings.TrimPrefix(version, "==")
		} else {
			pkg += " (all versions)"
		}
		stateLabel := strings.ReplaceAll(chat.SafeLine(req.State), "_", " ")
		fmt.Fprintf(&text, "%s  %s  %s  [%s]\n", chat.SafeLine(req.ID), stateLabel, chat.SafeLine(pkg), chat.SafeLine(req.Rule))

		requester := requestField(req.Requester)
		if req.RequesterKind == "device" {
			fmt.Fprintf(&text, "  Device: %s", cmp.Or(requestField(req.DeviceID), "unknown"))
			if requester != "" {
				fmt.Fprintf(&text, "  Unverified label: %s", requester)
			}
		} else {
			fmt.Fprintf(&text, "  Requested by: %s", cmp.Or(requester, "unknown"))
		}
		if req.RequestedDays != nil && *req.RequestedDays > 0 {
			fmt.Fprintf(&text, "  Days requested: %d", *req.RequestedDays)
		}
		text.WriteByte('\n')
		if reason := requestField(req.Reason); reason != "" {
			fmt.Fprintf(&text, "  Reason: %s\n", reason)
		}
		if who := requestField(req.DecidedBy); who != "" {
			if who == "policy" {
				who = "workspace policy"
			}
			fmt.Fprintf(&text, "  Decided by: %s\n", who)
		}
		if note := requestField(req.DecisionNote); note != "" {
			fmt.Fprintf(&text, "  Decision note: %s\n", note)
		}
		if status := requestField(req.ExceptionState); status != "" {
			fmt.Fprintf(&text, "  Exception: %s\n", status)
		}
		if expiry := requestField(req.ExceptionExpiresAt); expiry != "" {
			fmt.Fprintf(&text, "  Expiry: %s\n", expiry)
		}
	}
	_, err = io.WriteString(out, text.String())
	return err
}

func requestField(value *string) string {
	if value == nil {
		return ""
	}
	return chat.SafeLine(*value)
}

func newPackagesRequestsApproveCommand() *cobra.Command {
	var (
		days       int
		note       string
		scopeKind  string
		scopeValue string
		overrides  []string
		jsonOut    bool
	)
	cmd := &cobra.Command{
		Use:     "approve <request-id>",
		Short:   "Approve a pending package exception request",
		Example: "  nullify packages requests approve req_123 --days 30 --note \"Reviewed and approved\"",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			if days < 0 || days > 365 {
				return usageError("--days must be between 0 and 365")
			}
			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			return runPackagesRequestApprove(ctx, cmd.OutOrStdout(), client, args[0], days, note, scopeKind, scopeValue, overrides, asJSON)
		},
	}
	cmd.Flags().IntVar(&days, "days", 0, "Approval duration in days (0 uses policy default)")
	cmd.Flags().StringVar(&note, "note", "", "Decision note recorded with the approval")
	cmd.Flags().StringVar(&scopeKind, "scope-kind", "", "Exception scope kind (e.g. tenant, device, user)")
	cmd.Flags().StringVar(&scopeValue, "scope-value", "", "Exception scope value")
	cmd.Flags().StringSliceVar(&overrides, "override", nil, "Specific policy rules overridden by this exception")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the response as JSON")
	return cmd
}

func runPackagesRequestApprove(
	ctx context.Context,
	out io.Writer,
	client *api.Client,
	requestID string,
	days int,
	note, scopeKind, scopeValue string,
	overrides []string,
	asJSON bool,
) error {
	in := api.CreatePkgfirewallExceptionRequestsRequestIdApproveInput{
		RequestID: strings.TrimSpace(requestID),
		Overrides: overrides,
	}
	if days > 0 {
		d := days
		in.Days = &d
	}
	if trimmed := strings.TrimSpace(note); trimmed != "" {
		in.Note = &trimmed
	}
	if trimmed := strings.TrimSpace(scopeKind); trimmed != "" {
		in.ScopeKind = &trimmed
	}
	if trimmed := strings.TrimSpace(scopeValue); trimmed != "" {
		in.ScopeValue = &trimmed
	}
	resp, err := client.CreatePkgfirewallExceptionRequestsRequestIdApprove(ctx, in)
	if err != nil {
		return networkError("cannot approve package exception request %s: %w", requestID, err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	req := resp.Request
	fmt.Fprintf(out, "Approved package exception request %s (%s) for %s:%s.\n",
		chat.SafeLine(req.ID), chat.SafeLine(req.State), chat.SafeLine(req.Ecosystem), chat.SafeLine(req.Name))
	if req.ExceptionID != nil && *req.ExceptionID != "" {
		fmt.Fprintf(out, "Exception ID: %s\n", chat.SafeLine(*req.ExceptionID))
	}
	return nil
}

func newPackagesRequestsDenyCommand() *cobra.Command {
	var (
		note    string
		jsonOut bool
	)
	cmd := &cobra.Command{
		Use:     "deny <request-id>",
		Short:   "Deny a pending package exception request",
		Example: "  nullify packages requests deny req_123 --note \"Package does not meet security bar\"",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := withStopSignals(packagesContext(cmd))
			defer stop()

			asJSON, err := wantsPackagesJSON(cmd, jsonOut)
			if err != nil {
				return err
			}
			client, err := authenticatedOrgAPIClient(ctx)
			if err != nil {
				return err
			}
			return runPackagesRequestDeny(ctx, cmd.OutOrStdout(), client, args[0], note, asJSON)
		},
	}
	cmd.Flags().StringVar(&note, "note", "", "Decision note explaining why the request was denied")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Write the response as JSON")
	return cmd
}

func runPackagesRequestDeny(ctx context.Context, out io.Writer, client *api.Client, requestID, note string, asJSON bool) error {
	in := api.CreatePkgfirewallExceptionRequestsRequestIdDenyInput{
		RequestID: strings.TrimSpace(requestID),
	}
	if trimmed := strings.TrimSpace(note); trimmed != "" {
		in.Note = &trimmed
	}
	resp, err := client.CreatePkgfirewallExceptionRequestsRequestIdDeny(ctx, in)
	if err != nil {
		return networkError("cannot deny package exception request %s: %w", requestID, err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	req := resp.Request
	fmt.Fprintf(out, "Denied package exception request %s (%s) for %s:%s.\n",
		chat.SafeLine(req.ID), chat.SafeLine(req.State), chat.SafeLine(req.Ecosystem), chat.SafeLine(req.Name))
	return nil
}
