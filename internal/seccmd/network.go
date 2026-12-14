package seccmd

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
)

var contextID = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,255}$`)

type networkSummary struct {
	Account   string          `json:"accountId"`
	Provider  string          `json:"provider,omitempty"`
	Status    string          `json:"scanStatus,omitempty"`
	Coverage  string          `json:"discoveryCompleteness,omitempty"`
	Completed string          `json:"completedAt,omitempty"`
	Metrics   []networkMetric `json:"metrics"`
}

type networkMetric struct {
	Name  string `json:"name"`
	Count *int   `json:"count"`
}

func (s *Service) network(ctx context.Context, line string) (Result, error) {
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := CloudNetwork(ctx, c, strings.TrimSpace(line))
	return Result{Text: v.Text, Work: v.work}, err
}

// CloudNetwork reads aggregate network posture from one stored account overview.
func CloudNetwork(ctx context.Context, c *api.Client, account string) (View, error) {
	if !contextID.MatchString(account) || safeCell(account, 256) != account {
		return View{}, fmt.Errorf("%w: supply one cloud account ID from repository context", ErrUsage)
	}
	out, err := c.ListContextCloudReconAccountsAccountIdOverview(ctx, api.ListContextCloudReconAccountsAccountIdOverviewInput{AccountID: account})
	if err != nil {
		return View{}, fmt.Errorf("read cloud network overview: %w", err)
	}
	o := out.Overview
	if o == nil || value(o.AccountID) != account || o.Exposure == nil {
		return View{}, fmt.Errorf("%w: no matching account exposure summary", ErrUnreadableResponse)
	}
	summary := networkSummary{
		Account: account, Provider: safeCell(value(o.Provider), 32), Status: safeCell(value(o.ScanStatus), 32),
		Coverage: safeCell(value(o.DiscoveryCompleteness), 64),
	}
	if o.Metadata != nil {
		summary.Completed = safeCell(value(o.Metadata.CompletedAt), 64)
	}
	page := &output.WorkPage{
		Title: "Network · " + account, Number: 1, Unpaged: true,
		Scope: fmt.Sprintf("%s · Scan %s · Coverage %s", cmp.Or(summary.Provider, "Cloud"), cmp.Or(summary.Status, "unknown"), cmp.Or(summary.Coverage, "unknown")),
	}
	if summary.Completed != "" {
		page.Scope += " · " + summary.Completed
	}
	var text strings.Builder
	fmt.Fprintf(&text, "%s\n%s", page.Title, page.Scope)
	add := func(name string, count *int, advice string) {
		n := "?"
		if count != nil {
			n = strconv.Itoa(*count)
		} else {
			advice = "No count reported in this snapshot."
		}
		summary.Metrics = append(summary.Metrics, networkMetric{name, count})
		fmt.Fprintf(&text, "\n%s  %s", n, name)
		label := n + " · " + name
		page.Items = append(page.Items, output.WorkItem{
			ID: name, Title: name, Status: n, Context: advice,
			Open: func(ctx context.Context) (string, error) {
				return label + "\n" + page.Scope + "\n\n" + advice + "\n\nCounts reflect this account snapshot. Check coverage and scan date before drawing conclusions.", ctx.Err()
			},
		})
	}
	e := o.Exposure
	add("High or critical exposures", e.CriticalNetworkExposureCount, "Review high and critical findings with the cloud owner.")
	add("Sensitive stores with public access", e.PublicDataStoreCount, "Confirm public access is intended and approved.")
	add("Internet-reachable services", e.InternetReachableServiceCount, "Check service ownership and public access requirements.")
	add("Internet-reachable flows", e.InternetReachableFlowCount, "Review flow approvals against the network policy.")
	add("Wide-open cross-account links", e.WideOpenCrossAccountCount, "Verify the approved account scope with the identity team.")
	add("Blocking coverage gaps", o.GraphGapsBlocking, "Resolve coverage gaps before treating zero counts as conclusive.")
	page.Text = text.String()
	page.Load = func(ctx context.Context, _ int, _ string) (*output.WorkPage, error) {
		v, err := CloudNetwork(ctx, c, account)
		return v.work, err
	}
	v, err := newView(summary, page.Text)
	v.work = page
	return v, err
}
