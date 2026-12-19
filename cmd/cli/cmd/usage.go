package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"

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
	UserID            string                `json:"userId"`
	DailySpentCents   int64                 `json:"dailySpentCents"`
	DailyLimitCents   int64                 `json:"dailyLimitCents"`
	MonthlySpentCents int64                 `json:"monthlySpentCents"`
	MonthlyLimitCents int64                 `json:"monthlyLimitCents"`
	SoftWarningPct    int                   `json:"softWarningPct"`
	EnforcementMode   string                `json:"enforcementMode"`
	SoftWarningActive bool                  `json:"softWarningActive"`
	HardBlocked       bool                  `json:"hardBlocked"`
	IsBlocked         bool                  `json:"isBlocked"`
	AllowedModels     []string              `json:"allowedModels"`
	HasOverride       bool                  `json:"hasOverride"`
	OverrideUntil     string                `json:"overrideUntil"`
	DailyResetAt      string                `json:"dailyResetAt"`
	MonthlyResetAt    string                `json:"monthlyResetAt"`
	BySource          []aiLimitsSourceUsage `json:"bySource"`
}

var usageClientFactory = func(ctx context.Context) (*api.Client, error) {
	return getAPIClient(ctx)
}

func newUsageCmd() *cobra.Command {
	usageCmd := &cobra.Command{
		Use:   "usage",
		Short: "Inspect personal AI billing usage and limits",
	}

	var jsonOutput bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show your personal AI spend, limits, and per-source breakdown",
		Example: `  nullify usage status
  nullify usage status --json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := usageClientFactory(cmd.Context())
			if err != nil {
				return err
			}
			status, raw, err := fetchAILimitsMe(cmd.Context(), c)
			if err != nil {
				return networkError("fetching AI usage limits: %w", err)
			}
			if jsonOutput || (cmd.Flags().Changed("output") && outputFmt == "json") {
				var pretty any
				if json.Unmarshal(raw, &pretty) == nil {
					enc := json.NewEncoder(cmd.OutOrStdout())
					enc.SetIndent("", "  ")
					return enc.Encode(pretty)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			return renderUsageStatus(cmd.OutOrStdout(), status)
		},
	}
	statusCmd.Flags().BoolVar(&jsonOutput, "json", false, "Output raw JSON response")

	usageCmd.AddCommand(statusCmd)
	return usageCmd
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

func renderUsageStatus(w io.Writer, st aiLimitsStatus) error {
	fmt.Fprintln(w, "AI Usage & Limits")
	if st.UserID != "" {
		fmt.Fprintf(w, "User:        %s\n", output.Cell(st.UserID, 80))
	}

	state := "OK"
	switch {
	case st.HardBlocked || st.IsBlocked:
		state = "HARD BLOCKED"
	case st.SoftWarningActive:
		state = "SOFT WARNING"
	}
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
		usageProgressBar(st.DailySpentCents, st.DailyLimitCents, 24),
		formatUsageCents(st.DailySpentCents),
		formatUsageCap(st.DailyLimitCents),
	)
	fmt.Fprintf(w, "Monthly:     %s  %s / %s\n",
		usageProgressBar(st.MonthlySpentCents, st.MonthlyLimitCents, 24),
		formatUsageCents(st.MonthlySpentCents),
		formatUsageCap(st.MonthlyLimitCents),
	)

	if st.DailyResetAt != "" || st.MonthlyResetAt != "" {
		fmt.Fprintln(w)
		if st.DailyResetAt != "" {
			fmt.Fprintf(w, "Daily reset:   %s\n", output.Cell(st.DailyResetAt, 40))
		}
		if st.MonthlyResetAt != "" {
			fmt.Fprintf(w, "Monthly reset: %s\n", output.Cell(st.MonthlyResetAt, 40))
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

func formatUsageCap(cents int64) string {
	if cents <= 0 {
		return "unlimited"
	}
	return formatUsageCents(cents)
}

func usageProgressBar(spent, limit int64, width int) string {
	if limit <= 0 {
		return "[" + strings.Repeat("-", width) + "]   n/a"
	}
	ratio := float64(spent) / float64(limit)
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
