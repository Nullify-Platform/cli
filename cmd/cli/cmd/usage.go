package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

type aiLimitsSourceUsage struct {
	Source       string `json:"source"`
	DailyCents   int64  `json:"dailyCents"`
	MonthlyCents int64  `json:"monthlyCents"`
}

type aiLimitsStatus struct {
	UserID               string                `json:"userId"`
	DailySpentCents      int64                 `json:"dailySpentCents"`
	DailyLimitCents      int64                 `json:"-"`
	DailyLimitCentsPtr   *int64                `json:"dailyLimitCents"`
	MonthlySpentCents    int64                 `json:"monthlySpentCents"`
	MonthlyLimitCents    int64                 `json:"-"`
	MonthlyLimitCentsPtr *int64                `json:"monthlyLimitCents"`
	SoftWarningPct       int                   `json:"softWarningPct"`
	EnforcementMode      string                `json:"enforcementMode"`
	SoftWarningActive    bool                  `json:"softWarningActive"`
	HardBlocked          bool                  `json:"hardBlocked"`
	IsBlocked            bool                  `json:"isBlocked"`
	AllowedModels        []string              `json:"allowedModels"`
	HasOverride          bool                  `json:"hasOverride"`
	OverrideUntil        string                `json:"overrideUntil"`
	DailyResetAt         string                `json:"dailyResetAt"`
	MonthlyResetAt       string                `json:"monthlyResetAt"`
	BySource             []aiLimitsSourceUsage `json:"bySource"`
}

func (s *aiLimitsStatus) UnmarshalJSON(data []byte) error {
	type alias aiLimitsStatus
	var dec alias
	if err := json.Unmarshal(data, &dec); err != nil {
		return err
	}
	*s = aiLimitsStatus(dec)
	if s.DailyLimitCentsPtr != nil {
		s.DailyLimitCents = *s.DailyLimitCentsPtr
	}
	if s.MonthlyLimitCentsPtr != nil {
		s.MonthlyLimitCents = *s.MonthlyLimitCentsPtr
	}
	return nil
}

type aiLimitDefaults struct {
	Enabled           bool     `json:"enabled"`
	DailyLimitCents   *int64   `json:"dailyLimitCents"`
	MonthlyLimitCents *int64   `json:"monthlyLimitCents"`
	SoftWarningPct    int      `json:"softWarningPct"`
	EnforcementMode   string   `json:"enforcementMode"`
	AllowedModels     []string `json:"allowedModels"`
	UpdatedAt         string   `json:"updatedAt,omitempty"`
	UpdatedBy         string   `json:"updatedBy,omitempty"`
}

type aiLimitUserEntry struct {
	UserID            string   `json:"userId"`
	Username          string   `json:"username,omitempty"`
	Name              string   `json:"name,omitempty"`
	Email             string   `json:"email,omitempty"`
	Role              string   `json:"role,omitempty"`
	DailySpentCents   int64    `json:"dailySpentCents"`
	DailyLimitCents   *int64   `json:"dailyLimitCents"`
	MonthlySpentCents int64    `json:"monthlySpentCents"`
	MonthlyLimitCents *int64   `json:"monthlyLimitCents"`
	SoftWarningPct    int      `json:"softWarningPct"`
	EnforcementMode   string   `json:"enforcementMode"`
	SoftWarningActive bool     `json:"softWarningActive"`
	HardBlocked       bool     `json:"hardBlocked"`
	IsBlocked         bool     `json:"isBlocked"`
	AllowedModels     []string `json:"allowedModels"`
	HasOverride       bool     `json:"hasOverride"`
	OverrideUntil     string   `json:"overrideUntil,omitempty"`
}

type aiLimitUsersResponse struct {
	Users []aiLimitUserEntry `json:"users"`
}

var (
	usageClientFactory = func(ctx context.Context) (*api.Client, error) {
		return getAPIClient(ctx)
	}
	usageNow = time.Now
)

func newUsageCmd() *cobra.Command {
	var jsonOutput bool

	runStatus := func(cmd *cobra.Command, _ []string) error {
		c, err := usageClientFactory(cmd.Context())
		if err != nil {
			return err
		}
		status, raw, err := fetchAILimitsMe(cmd.Context(), c)
		if err != nil {
			return mapUsageAPIError("fetching AI usage limits", err)
		}
		return writeStructuredOutput(cmd, jsonOutput, raw, func(w io.Writer) error {
			return renderUsageStatus(w, status)
		})
	}

	usageCmd := &cobra.Command{
		Use:   "usage",
		Short: "Inspect AI billing usage and limits",
		Example: `  nullify usage
  nullify usage status
  nullify usage status --json
  nullify usage defaults
  nullify usage users`,
		Args: cobra.NoArgs,
		RunE: runStatus,
	}
	usageCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Output raw JSON response")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show your personal AI spend, limits, and per-source breakdown",
		Example: `  nullify usage status
  nullify usage status --json
  nullify usage status -o yaml`,
		Args: cobra.NoArgs,
		RunE: runStatus,
	}

	defaultsCmd := &cobra.Command{
		Use:   "defaults",
		Short: "Show the organization's default per-user AI spend limits and allowed models",
		Example: `  nullify usage defaults
  nullify usage defaults --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := usageClientFactory(cmd.Context())
			if err != nil {
				return err
			}
			defaults, raw, err := fetchAILimitDefaults(cmd.Context(), c)
			if err != nil {
				return mapUsageAPIError("fetching AI limit defaults", err)
			}
			return writeStructuredOutput(cmd, jsonOutput, raw, func(w io.Writer) error {
				return renderUsageDefaults(w, defaults)
			})
		},
	}

	var (
		search string
		limit  int
		offset int
	)
	usersCmd := &cobra.Command{
		Use:   "users",
		Short: "List organization users with their current AI spend, limits, and overrides",
		Example: `  nullify usage users
  nullify usage users --search alice --limit 25
  nullify usage users -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if limit < 0 || limit > 200 {
				return usageError("--limit must be between 0 and 200")
			}
			if offset < 0 {
				return usageError("--offset must be non-negative")
			}
			c, err := usageClientFactory(cmd.Context())
			if err != nil {
				return err
			}
			q := url.Values{}
			if strings.TrimSpace(search) != "" {
				q.Set("search", strings.TrimSpace(search))
			}
			if limit > 0 {
				q.Set("limit", strconv.Itoa(limit))
			}
			if offset > 0 {
				q.Set("offset", strconv.Itoa(offset))
			}
			users, raw, err := fetchAILimitUsers(cmd.Context(), c, q)
			if err != nil {
				return mapUsageAPIError("fetching AI limit users", err)
			}
			return writeStructuredOutput(cmd, jsonOutput, raw, func(w io.Writer) error {
				return renderUsageUsers(w, users)
			})
		},
	}
	usersCmd.Flags().StringVar(&search, "search", "", "Filter users by name, username, or email")
	usersCmd.Flags().IntVar(&limit, "limit", 0, "Maximum number of users to return (1-200)")
	usersCmd.Flags().IntVar(&offset, "offset", 0, "Pagination offset")

	usageCmd.AddCommand(statusCmd, defaultsCmd, usersCmd)
	return usageCmd
}

func mapUsageAPIError(action string, err error) error {
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden {
			return authError("%s: %w", action, err)
		}
		if apiErr.StatusCode >= http.StatusInternalServerError {
			return networkError("%s: %w", action, err)
		}
		return fmt.Errorf("%s: %w", action, err)
	}
	return networkError("%s: %w", action, err)
}

func writeStructuredOutput(cmd *cobra.Command, asJSON bool, raw []byte, renderHuman func(io.Writer) error) error {
	if asJSON {
		return writePrettyJSON(cmd.OutOrStdout(), raw)
	}
	switch format := output.Format(cmd); format {
	case "table":
		return renderHuman(cmd.OutOrStdout())
	case "yaml":
		return output.Print(cmd, raw)
	case "json":
		return writePrettyJSON(cmd.OutOrStdout(), raw)
	default:
		return usageError("unsupported output format %q; choose table, json or yaml", format)
	}
}

func writePrettyJSON(w io.Writer, raw []byte) error {
	var pretty any
	if json.Unmarshal(raw, &pretty) == nil {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(pretty)
	}
	_, err := fmt.Fprintln(w, string(raw))
	return err
}

func fetchAILimitsMe(ctx context.Context, c *api.Client) (aiLimitsStatus, []byte, error) {
	data, err := doCmdAPIGet(ctx, c, "/admin/ai-limits/me", nil)
	if err != nil {
		return aiLimitsStatus{}, nil, err
	}
	var status aiLimitsStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return aiLimitsStatus{}, nil, fmt.Errorf("decode AI limits response: %w", err)
	}
	return status, data, nil
}

func fetchAILimitDefaults(ctx context.Context, c *api.Client) (aiLimitDefaults, []byte, error) {
	data, err := doCmdAPIGet(ctx, c, "/admin/settings/ai-limits/defaults", nil)
	if err != nil {
		return aiLimitDefaults{}, nil, err
	}
	var envelope struct {
		Defaults *aiLimitDefaults `json:"defaults"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return aiLimitDefaults{}, nil, fmt.Errorf("decode AI limit defaults response: %w", err)
	}
	if envelope.Defaults != nil {
		return *envelope.Defaults, data, nil
	}
	var flat aiLimitDefaults
	if err := json.Unmarshal(data, &flat); err != nil {
		return aiLimitDefaults{}, nil, fmt.Errorf("decode AI limit defaults response: %w", err)
	}
	return flat, data, nil
}

func fetchAILimitUsers(ctx context.Context, c *api.Client, query url.Values) (aiLimitUsersResponse, []byte, error) {
	data, err := doCmdAPIGet(ctx, c, "/admin/settings/ai-limits/users", query)
	if err != nil {
		return aiLimitUsersResponse{}, nil, err
	}
	var resp aiLimitUsersResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return aiLimitUsersResponse{}, nil, fmt.Errorf("decode AI limit users response: %w", err)
	}
	return resp, data, nil
}

func renderUsageStatus(w io.Writer, st aiLimitsStatus) error {
	now := usageNow()
	fmt.Fprintln(w, "AI Usage & Limits")
	if st.UserID != "" {
		fmt.Fprintf(w, "User:        %s\n", output.Cell(st.UserID, 80))
	}

	state := usageLimitState(st.HardBlocked || st.IsBlocked, st.SoftWarningActive)
	if st.EnforcementMode != "" {
		fmt.Fprintf(w, "Status:      %s (enforcement: %s)\n", state, output.Cell(st.EnforcementMode, 30))
	} else {
		fmt.Fprintf(w, "Status:      %s\n", state)
	}

	if st.SoftWarningPct > 0 {
		fmt.Fprintf(w, "Soft warn:   %d%%\n", st.SoftWarningPct)
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "Daily:       %s  %s / %s\n",
		usageProgressBar(st.DailySpentCents, st.DailyLimitCentsPtr, 24),
		formatUsageCents(st.DailySpentCents),
		formatUsageCap(st.DailyLimitCentsPtr),
	)
	fmt.Fprintf(w, "Monthly:     %s  %s / %s\n",
		usageProgressBar(st.MonthlySpentCents, st.MonthlyLimitCentsPtr, 24),
		formatUsageCents(st.MonthlySpentCents),
		formatUsageCap(st.MonthlyLimitCentsPtr),
	)

	if st.DailyResetAt != "" || st.MonthlyResetAt != "" {
		fmt.Fprintln(w)
		if st.DailyResetAt != "" {
			fmt.Fprintf(w, "Daily reset:   %s\n", formatResetTimestamp(st.DailyResetAt, now))
		}
		if st.MonthlyResetAt != "" {
			fmt.Fprintf(w, "Monthly reset: %s\n", formatResetTimestamp(st.MonthlyResetAt, now))
		}
	}

	if st.HasOverride {
		until := st.OverrideUntil
		if until == "" {
			until = "active"
		}
		fmt.Fprintf(w, "Override:      active until %s\n", output.Cell(until, 40))
	}

	if len(st.AllowedModels) > 0 {
		models := make([]string, 0, len(st.AllowedModels))
		for _, m := range st.AllowedModels {
			models = append(models, output.Cell(m, 64))
		}
		fmt.Fprintf(w, "Allowed models: %s\n", strings.Join(models, ", "))
	}

	knownSources := []string{"cli_chat", "ai_gateway", "cloud_sandbox", "cli_proxy"}
	byName := make(map[string]aiLimitsSourceUsage, len(st.BySource))
	var extra []string
	for _, src := range st.BySource {
		byName[src.Source] = src
		if !containsString(knownSources, src.Source) {
			extra = append(extra, src.Source)
		}
	}

	if len(st.BySource) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Breakdown by source")
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SOURCE\tDAILY\tMONTHLY")
		for _, name := range append(knownSources, extra...) {
			src, ok := byName[name]
			if !ok {
				continue
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", output.Cell(src.Source, 24), formatUsageCents(src.DailyCents), formatUsageCents(src.MonthlyCents))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	return nil
}

func renderUsageDefaults(w io.Writer, d aiLimitDefaults) error {
	fmt.Fprintln(w, "Organization AI Limit Defaults")
	enabled := "disabled"
	if d.Enabled {
		enabled = "enabled"
	}
	fmt.Fprintf(w, "Enabled:       %s\n", enabled)
	if d.EnforcementMode != "" {
		fmt.Fprintf(w, "Enforcement:   %s\n", output.Cell(d.EnforcementMode, 30))
	}
	if d.SoftWarningPct > 0 {
		fmt.Fprintf(w, "Soft warn:     %d%%\n", d.SoftWarningPct)
	}
	fmt.Fprintf(w, "Daily limit:   %s\n", formatUsageCap(d.DailyLimitCents))
	fmt.Fprintf(w, "Monthly limit: %s\n", formatUsageCap(d.MonthlyLimitCents))
	if len(d.AllowedModels) > 0 {
		models := make([]string, 0, len(d.AllowedModels))
		for _, m := range d.AllowedModels {
			models = append(models, output.Cell(m, 64))
		}
		fmt.Fprintf(w, "Allowed models: %s\n", strings.Join(models, ", "))
	}
	if d.UpdatedAt != "" {
		if d.UpdatedBy != "" {
			fmt.Fprintf(w, "Updated:       %s by %s\n", output.Cell(d.UpdatedAt, 40), output.Cell(d.UpdatedBy, 64))
		} else {
			fmt.Fprintf(w, "Updated:       %s\n", output.Cell(d.UpdatedAt, 40))
		}
	}
	return nil
}

func renderUsageUsers(w io.Writer, resp aiLimitUsersResponse) error {
	if len(resp.Users) == 0 {
		fmt.Fprintln(w, "No users found.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "USER\tSTATUS\tDAILY\tMONTHLY\tOVERRIDE")
	for _, u := range resp.Users {
		label := u.Username
		if label == "" {
			label = u.Email
		}
		if label == "" {
			label = u.Name
		}
		if label == "" {
			label = u.UserID
		}
		status := usageLimitState(u.HardBlocked || u.IsBlocked, u.SoftWarningActive)
		daily := fmt.Sprintf("%s / %s", formatUsageCents(u.DailySpentCents), formatUsageCap(u.DailyLimitCents))
		monthly := fmt.Sprintf("%s / %s", formatUsageCents(u.MonthlySpentCents), formatUsageCap(u.MonthlyLimitCents))
		override := "-"
		if u.HasOverride {
			if u.OverrideUntil != "" {
				override = "until " + output.Cell(u.OverrideUntil, 32)
			} else {
				override = "active"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			output.Cell(label, 40),
			status,
			daily,
			monthly,
			override,
		)
	}
	return tw.Flush()
}

func usageLimitState(blocked, warning bool) string {
	switch {
	case blocked:
		return "HARD BLOCKED"
	case warning:
		return "SOFT WARNING"
	default:
		return "OK"
	}
}

func formatResetTimestamp(raw string, now time.Time) string {
	safe := output.Cell(raw, 40)
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		ts, err = time.Parse(time.RFC3339, raw)
	}
	if err != nil || !ts.After(now) {
		return safe
	}
	return fmt.Sprintf("%s (resets in %s)", safe, formatRelativeDuration(ts.Sub(now)))
}

func formatRelativeDuration(d time.Duration) string {
	if d < time.Minute {
		return "<1m"
	}
	totalMins := int(d / time.Minute)
	days := totalMins / (60 * 24)
	hours := (totalMins % (60 * 24)) / 60
	mins := totalMins % 60
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	default:
		return fmt.Sprintf("%dm", mins)
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func formatUsageCents(cents int64) string {
	return fmt.Sprintf("$%.2f", float64(cents)/100.0)
}

func formatUsageCap(cents *int64) string {
	if cents == nil || *cents < 0 {
		return "unlimited"
	}
	return formatUsageCents(*cents)
}

func usageProgressBar(spent int64, limit *int64, width int) string {
	if limit == nil || *limit < 0 {
		return "[" + strings.Repeat("-", width) + "]   n/a"
	}
	if *limit == 0 {
		return "[" + strings.Repeat("#", width) + "] 100%"
	}
	ratio := float64(spent) / float64(*limit)
	filled := int(ratio*float64(width) + 0.5)
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return fmt.Sprintf("[%s%s] %3.0f%%", strings.Repeat("#", filled), strings.Repeat("-", width-filled), ratio*100)
}

func cmdAPIHostFromBaseURL(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return strings.TrimPrefix(baseURL, "https://")
	}
	if u.Scheme == "https" && u.Path != "" && u.Path != "/" {
		return baseURL
	}
	return u.Host
}

func doCmdAPIGet(ctx context.Context, c *api.Client, path string, query url.Values) ([]byte, error) {
	merged := url.Values{}
	for k, v := range c.DefaultParams {
		merged.Set(k, v)
	}
	for k, vals := range query {
		for i, v := range vals {
			if i == 0 {
				merged.Set(k, v)
			} else {
				merged.Add(k, v)
			}
		}
	}

	fullURL := c.BaseURL + path
	if len(merged) > 0 {
		fullURL += "?" + merged.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	if c.Token != "" && client.BearerAllowed(cmdAPIHostFromBaseURL(c.BaseURL), req) {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("User-Agent", "Nullify-CLI/"+api.Version)

	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, apierror.HandleErrorForRoute(resp, path)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 10<<20))
}
