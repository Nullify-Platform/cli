package seccmd

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
)

// Page specifies a one-based result window.
type Page struct{ Number, Limit int }

// Validate checks the maximum page size and offset.
func (p Page) Validate() error {
	if p.Number < 1 || p.Limit < 1 || p.Limit > 100 || p.Number > math.MaxInt32/p.Limit {
		return fmt.Errorf("%w: use --page 1 or higher and --limit 1 to 100 within the supported range", ErrUsage)
	}
	return nil
}

func (s *Service) queueView(ctx context.Context, name, line string) (Result, error) {
	flags := []string{"page", "limit"}
	if name == "inbox" {
		flags = append(flags, "team", "state")
	}
	a, err := parseArgs(line, nil, flags)
	if err != nil {
		return Result{}, err
	}
	if len(a.positionals) > 1 || len(a.positionals) > 0 && (len(a.flags) > 0 || name == "activity") {
		return Result{}, fmt.Errorf("%w: /%s takes a page or a single supported item ID", ErrUsage, name)
	}
	page, err := a.positiveInt("page", 1)
	if err != nil {
		return Result{}, err
	}
	limit, err := a.positiveInt("limit", maxListRows)
	if err != nil {
		return Result{}, err
	}
	p := Page{page, limit}
	if err := p.Validate(); err != nil {
		return Result{}, err
	}
	if name == "reviews" {
		if len(a.positionals) != 0 {
			return Result{}, fmt.Errorf("%w: /reviews takes only --page and --limit", ErrUsage)
		}
		view, err := ListReviews(ctx, p)
		return Result{Text: view.Text, Work: view.work}, err
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	var view View
	switch {
	case name == "activity":
		view, err = Activity(ctx, c, p)
	case name == "inbox" && len(a.positionals) > 0:
		view, err = GetAction(ctx, c, a.positionals[0])
	case name == "inbox":
		view, err = ListActions(ctx, c, p, a.flags["team"], a.flags["state"])
	case len(a.positionals) > 0:
		view, err = GetCampaign(ctx, c, a.positionals[0])
	default:
		view, err = CampaignPage(ctx, c, p, false)
	}
	return Result{Text: view.Text, Work: view.work}, err
}

// Inbox lists visible work or reads an item.
func (s *Service) Inbox(ctx context.Context, line string) (Result, error) {
	if fields := strings.Fields(line); len(fields) > 0 && fields[0] == "reviews" {
		return s.queueView(ctx, "reviews", strings.Join(fields[1:], " "))
	}
	return s.queueView(ctx, "inbox", line)
}

// Campaigns lists campaigns or reads a campaign.
func (s *Service) Campaigns(ctx context.Context, line string) (Result, error) {
	return s.queueView(ctx, "campaigns", line)
}

// Activity lists recent events.
func (s *Service) Activity(ctx context.Context, line string) (Result, error) {
	return s.queueView(ctx, "activity", line)
}

// Activity reads one page of events.
func Activity(ctx context.Context, c *api.Client, p Page) (View, error) {
	if err := p.Validate(); err != nil {
		return View{}, err
	}
	out, err := c.ListManagerEvents(ctx, api.ListManagerEventsInput{Page: &p.Number, PageSize: &p.Limit})
	if err != nil {
		return View{}, fmt.Errorf("list events: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Organisation activity · page %d · %d events", p.Number, len(out.Events))
	for _, ev := range out.Events {
		fmt.Fprintf(&b, "\n%s  %s  %s  %s", output.Cell(ev.CreatedAt, 20), output.Cell(ev.ActionType, 40), output.Cell(ev.Status, 20), output.Cell(ev.Description, 160))
	}
	if len(out.Events) == p.Limit {
		fmt.Fprintf(&b, "\nCheck /activity --page %d --limit %d for more.", p.Number+1, p.Limit)
	}
	return newView(out, b.String())
}

// ListActions lists the caller's visible open items in priority order.
func ListActions(ctx context.Context, c *api.Client, p Page, team, state string) (View, error) {
	if err := p.Validate(); err != nil {
		return View{}, err
	}
	switch state {
	case "":
		state = "waiting"
	case "waiting", "active", "snoozed":
	default:
		return View{}, fmt.Errorf("%w: choose waiting, active or snoozed", ErrUsage)
	}
	in := api.ListManagerActionItemsInput{Page: &p.Number, PageSize: &p.Limit, Status: new("OPEN"), State: &state, Sort: new("priority")}
	if team != "" {
		in.TeamID = &team
	}
	out, err := c.ListManagerActionItems(ctx, in)
	if err != nil {
		return View{}, fmt.Errorf("list action items: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Visible action items · %s · page %d · %d of %d", state, p.Number, len(out.ActionItems), out.NumItems)
	if team != "" {
		fmt.Fprintf(&b, " · team %s", output.Cell(team, 64))
	}
	for _, it := range out.ActionItems {
		fmt.Fprintf(&b, "\n%s  %s  %s", output.Cell(it.ID, 64), output.Cell(deref(it.Severity), 16), output.Cell(it.Title, 120))
		if it.TeamID != nil {
			fmt.Fprintf(&b, " · team %s", output.Cell(*it.TeamID, 64))
		}
		if it.Blocked != nil && *it.Blocked {
			b.WriteString(" · blocked")
		}
	}
	if len(out.ActionItems) > 0 {
		b.WriteString("\n/inbox <id> or nullify actions get <id> for details.")
	}
	if p.Number*p.Limit < out.NumItems {
		fmt.Fprintf(&b, " Next page %d.", p.Number+1)
	}
	v, err := newView(out, b.String())
	if err == nil {
		v.work = actionPage(c, p, team, state, v.Text, out)
	}
	return v, err
}

// GetAction reads the question and decision permission for one action item.
func GetAction(ctx context.Context, c *api.Client, id string) (View, error) {
	out, err := c.GetManagerActionItemsActionItemId(ctx, api.GetManagerActionItemsActionItemIdInput{ActionItemID: id})
	if err != nil {
		return View{}, fmt.Errorf("read action item: %w", err)
	}
	it := out.ActionItem
	if it.ID == "" || it.ID != id {
		return View{}, fmt.Errorf("%w: unexpected action item ID", ErrUnreadableResponse)
	}
	text := actionDetail(it)
	return newView(out, text)
}

// ListCampaigns reads the first page of remediation campaigns.
func ListCampaigns(ctx context.Context, c *api.Client) (View, error) {
	return CampaignPage(ctx, c, Page{1, maxListRows}, false)
}

// CampaignPage reads one window or all pages, preserving the server order.
func CampaignPage(ctx context.Context, c *api.Client, p Page, all bool) (View, error) {
	if err := p.Validate(); err != nil {
		return View{}, err
	}
	if all && p.Number != 1 {
		return View{}, fmt.Errorf("%w: --all starts at page 1", ErrUsage)
	}
	var result struct {
		models.EndpointsGetCampaignsOutput
		Page     int  `json:"page"`
		Limit    int  `json:"limit"`
		HasMore  bool `json:"hasMore"`
		NextPage int  `json:"nextPage,omitempty"`
	}
	result.Page, result.Limit = p.Number, p.Limit
	seen := map[string]bool{}
	for page := p.Number; ; page++ {
		out, err := c.ListManagerCampaigns(ctx, api.ListManagerCampaignsInput{Page: &page, PageSize: &p.Limit})
		if err != nil {
			return View{}, fmt.Errorf("list campaigns page %d: %w", page, err)
		}
		result.Version = out.Version
		if all && len(out.Campaigns) > 0 {
			id := deref(out.Campaigns[0].ID)
			if id == "" || seen[id] {
				return View{}, fmt.Errorf("%w: missing or repeated campaign page %d", ErrUnreadableResponse, page)
			}
			seen[id] = true
		}
		result.Campaigns = append(result.Campaigns, out.Campaigns[:min(len(out.Campaigns), p.Limit)]...)
		if len(out.Campaigns) < p.Limit {
			break
		}
		if all {
			continue
		}
		result.HasMore = true
		if len(out.Campaigns) == p.Limit {
			next, err := c.ListManagerCampaigns(ctx, api.ListManagerCampaignsInput{Page: new(page*p.Limit + 1), PageSize: new(1)})
			if err != nil {
				return View{}, fmt.Errorf("check next campaign: %w", err)
			}
			result.HasMore = len(next.Campaigns) > 0
		}
		if result.HasMore {
			result.NextPage = page + 1
		}
		break
	}
	result.NumItems = len(result.Campaigns)
	if result.NumItems == 0 {
		v, err := newView(result, "No campaigns.")
		if err == nil && !all {
			v.work = campaignPage(c, p, v.Text, nil, false)
		}
		return v, err
	}
	var b strings.Builder
	fmt.Fprintln(&b, plural(result.NumItems, "campaign")+":")
	for _, cp := range result.Campaigns {
		fmt.Fprintf(&b, "%s  %-10s %s  %s\n", output.Cell(deref(cp.ID), 26), output.Cell(deref(cp.Status), 10), output.Cell(deref(cp.Title), 80), campaignDates(cp))
	}
	if result.HasMore {
		fmt.Fprintf(&b, "More campaigns: /campaigns --page %d --limit %d or nullify campaigns list --all.\n", result.NextPage, p.Limit)
	}
	b.WriteString("nullify campaigns get <id> shows one campaign.")
	v, err := newView(result, b.String())
	if err == nil && !all {
		v.work = campaignPage(c, p, v.Text, result.Campaigns, result.HasMore)
	}
	return v, err
}
