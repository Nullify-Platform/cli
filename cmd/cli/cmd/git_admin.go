package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type gitPolicyView struct {
	Revision               int64             `json:"revision"`
	Version                int               `json:"version"`
	Kind                   string            `json:"kind"`
	Owners                 string            `json:"owners,omitempty"`
	Domains                string            `json:"domains,omitempty"`
	ProtectedRefPatterns   []string          `json:"protectedRefPatterns,omitempty"`
	VulnMinSeverity        string            `json:"vulnMinSeverity,omitempty"`
	OverrideNotifySecurity bool              `json:"overrideNotifySecurity"`
	Rules                  map[string]string `json:"rules"`
}

type gitEventRecord struct {
	ID             string   `json:"id,omitempty"`
	CreatedAt      string   `json:"createdAt,omitempty"`
	Timestamp      string   `json:"timestamp,omitempty"`
	Action         string   `json:"action,omitempty"`
	Rule           string   `json:"rule,omitempty"`
	Rules          []string `json:"rules,omitempty"`
	Repository     string   `json:"repository,omitempty"`
	Command        string   `json:"command,omitempty"`
	RefName        string   `json:"refName,omitempty"`
	CommitSHA      string   `json:"commitSha,omitempty"`
	Actor          string   `json:"actor,omitempty"`
	UserEmail      string   `json:"userEmail,omitempty"`
	UserID         string   `json:"userId,omitempty"`
	OverrideReason string   `json:"overrideReason,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	Summary        string   `json:"summary,omitempty"`
}

type gitAdminGlobalFlags struct {
	host     string
	caBundle string
	output   string
}

func bindGitAdminGlobalFlags(fs *pflag.FlagSet) *gitAdminGlobalFlags {
	g := &gitAdminGlobalFlags{}
	fs.StringVar(&g.host, "host", "", "Nullify API host (overrides global --host)")
	fs.StringVar(&g.caBundle, "ca-bundle", "", "PEM file of extra certificate authorities")
	fs.StringVarP(&g.output, "output", "o", "", "Output format (table or json)")
	return g
}

func (g *gitAdminGlobalFlags) apply(fs *pflag.FlagSet, cmd *cobra.Command, jsonFlag bool) (asJSON bool, restore func(), err error) {
	prevHost, prevCA := host, caBundle
	restore = func() {
		host = prevHost
		caBundle = prevCA
	}
	if fs.Changed("host") {
		host = g.host
	}
	if fs.Changed("ca-bundle") {
		caBundle = g.caBundle
	}
	if fs.Changed("output") {
		switch g.output {
		case "json":
			return true, restore, nil
		case "table":
			return jsonFlag, restore, nil
		default:
			restore()
			return false, func() {}, usageError("this command writes table or json, not %q", g.output)
		}
	}
	asJSON, err = wantsPackagesJSON(cmd, jsonFlag)
	if err != nil {
		restore()
		return false, func() {}, err
	}
	return asJSON, restore, nil
}

func runGitPolicyCommand(ctx context.Context, cmd *cobra.Command, args []string) error {
	fs := pflag.NewFlagSet("git policy", pflag.ContinueOnError)
	fs.SetOutput(cmd.ErrOrStderr())
	var jsonOut, noCache bool
	fs.BoolVar(&jsonOut, "json", false, "Write the policy as JSON")
	fs.BoolVar(&noCache, "no-cache", false, "Bypass the local 60s firewall policy cache")
	gf := bindGitAdminGlobalFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return usageError("%w", err)
	}
	if fs.NArg() > 0 {
		return usageError("nullify git policy takes no positional arguments")
	}
	if noCache {
		ctx = gitfirewall.WithNoCache(ctx)
	}
	asJSON, restore, err := gf.apply(fs, cmd, jsonOut)
	if err != nil {
		return err
	}
	defer restore()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return authError("sign in with 'nullify auth login' first: %w", err)
	}
	return runGitPolicy(ctx, cmd.OutOrStdout(), authCtx.APIClient(), asJSON)
}

func runGitPolicy(ctx context.Context, out io.Writer, client *api.Client, asJSON bool) error {
	pol, err := gitfirewall.FetchPolicyCached(ctx, client)
	if err != nil {
		return networkError("cannot fetch Git firewall policy: %w", err)
	}
	rules := map[string]string{
		"destination":   string(pol.Destination.Effective()),
		"signatures":    string(pol.Signatures.Effective()),
		"author":        string(pol.Author.Effective()),
		"committer":     string(pol.Committer.Effective()),
		"protectedRefs": string(pol.ProtectedRefs.Effective()),
		"secrets":       string(pol.Secrets.Effective()),
		"codeVulns":     string(pol.CodeVulns.Effective()),
		"dependencies":  string(pol.Dependencies.Effective()),
		"packages":      string(pol.Packages.Effective()),
		"integrity":     string(pol.Integrity.Effective()),
		"automation":    string(pol.Automation.Effective()),
		"incomplete":    string(pol.Incomplete.Effective()),
	}
	view := gitPolicyView{
		Revision:               pol.Revision,
		Version:                pol.Version,
		Kind:                   pol.Kind,
		Owners:                 pol.Owners,
		Domains:                pol.Domains,
		ProtectedRefPatterns:   pol.ProtectedRefPatterns,
		VulnMinSeverity:        pol.VulnMinSeverity,
		OverrideNotifySecurity: pol.OverrideNotifySecurity,
		Rules:                  rules,
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
	}

	fmt.Fprintf(out, "Policy Revision:        %d\n", view.Revision)
	if view.Owners != "" {
		fmt.Fprintf(out, "Approved Owners:        %s\n", chat.SafeLine(view.Owners))
	}
	if view.Domains != "" {
		fmt.Fprintf(out, "Approved Domains:       %s\n", chat.SafeLine(view.Domains))
	}
	if len(view.ProtectedRefPatterns) > 0 {
		fmt.Fprintf(out, "Protected Ref Patterns: %s\n", chat.SafeLine(strings.Join(view.ProtectedRefPatterns, ", ")))
	}
	if view.VulnMinSeverity != "" {
		fmt.Fprintf(out, "Code Vuln Min Severity: %s\n", chat.SafeLine(view.VulnMinSeverity))
	}
	fmt.Fprintf(out, "Override Notify:        %t\n", view.OverrideNotifySecurity)

	ruleOrder := []string{
		"destination", "protectedRefs", "signatures", "author", "committer",
		"secrets", "codeVulns", "dependencies", "packages", "integrity", "automation", "incomplete",
	}
	fmt.Fprintln(out, "\nRules:")
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tTIER")
	for _, name := range ruleOrder {
		fmt.Fprintf(tw, "%s\t%s\n", name, chat.SafeLine(rules[name]))
	}
	return tw.Flush()
}

func runGitEventsCommand(ctx context.Context, cmd *cobra.Command, args []string) error {
	fs := pflag.NewFlagSet("git events", pflag.ContinueOnError)
	fs.SetOutput(cmd.ErrOrStderr())
	var (
		limit   int
		action  string
		jsonOut bool
	)
	fs.IntVar(&limit, "limit", 20, "Maximum number of recent Git firewall events to return (1-200)")
	fs.StringVar(&action, "action", "", "Filter events by action (audit, warn, block, override)")
	fs.BoolVar(&jsonOut, "json", false, "Write events as JSON")
	gf := bindGitAdminGlobalFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return usageError("%w", err)
	}
	if fs.NArg() > 0 {
		return usageError("nullify git events takes no positional arguments")
	}
	if limit <= 0 || limit > 200 {
		return usageError("--limit must be between 1 and 200")
	}
	asJSON, restore, err := gf.apply(fs, cmd, jsonOut)
	if err != nil {
		return err
	}
	defer restore()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return authError("sign in with 'nullify auth login' first: %w", err)
	}
	return runGitEvents(ctx, cmd.OutOrStdout(), authCtx.APIClient(), limit, action, asJSON)
}

func runGitEvents(ctx context.Context, out io.Writer, client *api.Client, limit int, action string, asJSON bool) error {
	query := url.Values{}
	if limit > 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	if a := strings.TrimSpace(action); a != "" {
		query.Set("action", a)
	}
	data, err := doCmdAPIGet(ctx, client, "/admin/git-firewall/events", query)
	if err != nil {
		return networkError("cannot list Git firewall events: %w", err)
	}
	var env struct {
		Events []gitEventRecord `json:"events"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return networkError("invalid Git firewall events response: %w", err)
	}
	if env.Events == nil {
		env.Events = []gitEventRecord{}
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"events": env.Events})
	}
	if len(env.Events) == 0 {
		fmt.Fprintln(out, "No recent Git firewall events.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIMESTAMP\tACTION\tRULE\tREPOSITORY\tCOMMAND\tACTOR\tDETAIL")
	for _, ev := range env.Events {
		ts := cmp.Or(strings.TrimSpace(ev.CreatedAt), strings.TrimSpace(ev.Timestamp), "-")
		act := cmp.Or(strings.TrimSpace(ev.Action), "-")
		rule := strings.TrimSpace(ev.Rule)
		if rule == "" && len(ev.Rules) > 0 {
			rule = strings.Join(ev.Rules, ",")
		}
		rule = cmp.Or(rule, "-")
		repo := cmp.Or(strings.TrimSpace(ev.Repository), "-")
		command := cmp.Or(strings.TrimSpace(ev.Command), "-")
		actor := cmp.Or(strings.TrimSpace(ev.Actor), strings.TrimSpace(ev.UserEmail), strings.TrimSpace(ev.UserID), "-")
		detail := cmp.Or(strings.TrimSpace(ev.OverrideReason), strings.TrimSpace(ev.Reason), strings.TrimSpace(ev.Summary), "-")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			chat.SafeLine(ts), chat.SafeLine(act), chat.SafeLine(rule),
			chat.SafeLine(repo), chat.SafeLine(command), chat.SafeLine(actor), chat.SafeLine(detail))
	}
	return tw.Flush()
}

func runGitRequestsCommand(ctx context.Context, cmd *cobra.Command, args []string) error {
	fs := pflag.NewFlagSet("git requests", pflag.ContinueOnError)
	fs.SetOutput(cmd.ErrOrStderr())
	var (
		requestID string
		jsonOut   bool
	)
	fs.StringVar(&requestID, "request-id", "", "Show a specific Git firewall request by ID")
	fs.BoolVar(&jsonOut, "json", false, "Write requests as JSON")
	gf := bindGitAdminGlobalFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return nil
		}
		return usageError("%w", err)
	}
	if fs.NArg() > 1 {
		return usageError("nullify git requests accepts at most one request ID argument")
	}
	if fs.NArg() == 1 {
		if requestID != "" {
			return usageError("pass a request ID either as an argument or with --request-id, not both")
		}
		requestID = strings.TrimSpace(fs.Arg(0))
	}
	asJSON, restore, err := gf.apply(fs, cmd, jsonOut)
	if err != nil {
		return err
	}
	defer restore()
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return authError("sign in with 'nullify auth login' first: %w", err)
	}
	return runGitRequests(ctx, cmd.OutOrStdout(), authCtx.APIClient(), requestID, asJSON)
}

func runGitRequests(ctx context.Context, out io.Writer, client *api.Client, requestID string, asJSON bool) error {
	in := api.ListAdminGitFirewallRequestsInput{}
	if id := strings.TrimSpace(requestID); id != "" {
		in.RequestID = &id
	}
	resp, err := client.ListAdminGitFirewallRequests(ctx, in)
	if err != nil {
		return networkError("cannot list Git firewall requests: %w", err)
	}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	if len(resp.Requests) == 0 {
		fmt.Fprintln(out, "No Git firewall approval requests found.")
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tREPOSITORY\tRULES\tREQUESTER\tEXPIRES\tREASON")
	for _, req := range resp.Requests {
		rules := "-"
		if len(req.Rules) > 0 {
			rules = strings.Join(req.Rules, ",")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			chat.SafeLine(req.ID),
			chat.SafeLine(req.Status),
			chat.SafeLine(req.Repository),
			chat.SafeLine(rules),
			chat.SafeLine(cmp.Or(req.RequestedBy, "-")),
			chat.SafeLine(cmp.Or(req.ExpiresAt, "-")),
			chat.SafeLine(cmp.Or(strings.TrimSpace(req.Reason), "-")),
		)
	}
	return tw.Flush()
}
