package seccmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/output"
)

func workReader(c *api.Client, id string, get func(context.Context, *api.Client, string) (View, error)) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\") || chat.SafeLine(id) != id {
			return "", fmt.Errorf("%w: invalid item ID", ErrUnreadableResponse)
		}
		view, err := get(ctx, c, id)
		return view.Text, err
	}
}

func decisionLabel(it models.EndpointsActionItem) string {
	if it.CallerMayDecide == nil {
		return "Decision permission unknown"
	}
	if *it.CallerMayDecide {
		return "You may decide"
	}
	return "View only"
}

func actionStatus(it models.EndpointsActionItem) string {
	status := output.Cell(deref(it.Severity), 16)
	if it.Blocked != nil && *it.Blocked {
		if status == "" {
			return "Blocked"
		}
		status = "Blocked · " + status
	}
	return status
}

func actionPage(c *api.Client, p Page, team, state, text string, out *models.EndpointsGetActionItemsOutput) *output.WorkPage {
	page := &output.WorkPage{
		Title: "Inbox", Number: p.Number, Text: text, More: p.Number*p.Limit < out.NumItems,
		Scope: fmt.Sprintf("%s · %d visible", state, out.NumItems),
		State: state, NextState: map[string]string{"waiting": "active", "active": "snoozed", "snoozed": "waiting"}[state],
		Load: func(ctx context.Context, n int, state string) (*output.WorkPage, error) {
			v, err := ListActions(ctx, c, Page{n, p.Limit}, team, state)
			return v.work, err
		},
	}
	if team != "" {
		page.Scope += " · team " + output.Cell(team, 64)
	} else {
		page.Scope += " · g GitHub PRs"
		page.Reviews = func(ctx context.Context) (*output.WorkPage, error) {
			v, err := ListReviews(ctx, Page{1, p.Limit})
			return v.work, err
		}
	}
	for _, it := range out.ActionItems {
		label := decisionLabel(it)
		if it.TeamID != nil {
			label += " · team " + output.Cell(*it.TeamID, 64)
		}
		page.Items = append(page.Items, output.WorkItem{
			ID: output.Cell(it.ID, 128), Title: output.Cell(it.Title, 160), Status: actionStatus(it),
			Context: label, Open: workReader(c, it.ID, GetAction),
		})
	}
	return page
}

func actionDetail(it models.EndpointsActionItem) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s · %s · %s", decisionLabel(it), output.Cell(string(it.Status), 20), output.Cell(it.State, 20))
	if status := actionStatus(it); status != "" {
		fmt.Fprintf(&b, " · %s", status)
	}
	if it.TeamID != nil {
		fmt.Fprintf(&b, " · team %s", output.Cell(*it.TeamID, 64))
	}
	fmt.Fprintf(&b, "\n%s\n\n%s\n%s", output.Cell(it.ID, 128), output.Cell(it.Title, 160), output.RedactSignedURLs(chat.SafeLine(it.DetailedQuestion)))
	if len(it.Findings)+len(it.PullRequests) > 0 {
		b.WriteString("\n")
	}
	for _, finding := range it.Findings {
		fmt.Fprintf(&b, "\nFinding · %s · %s  %s", output.Cell(string(finding.FindingType), 32), output.Cell(finding.FindingID, 128), output.Cell(deref(finding.Title), 160))
	}
	for _, pr := range it.PullRequests {
		fmt.Fprintf(&b, "\nPull request · %s  %s\n%s", output.Cell(deref(pr.Status), 24), output.Cell(deref(pr.Title), 160), output.Cell(pr.URL, 512))
	}
	return b.String()
}

func campaignPage(c *api.Client, p Page, text string, campaigns []models.ModelsCampaign, more bool) *output.WorkPage {
	page := &output.WorkPage{
		Title: "Campaigns", Number: p.Number, Text: text, More: more, Scope: "Remediation campaigns",
		Load: func(ctx context.Context, n int, _ string) (*output.WorkPage, error) {
			v, err := CampaignPage(ctx, c, Page{n, p.Limit}, false)
			return v.work, err
		},
	}
	for _, cp := range campaigns {
		id := deref(cp.ID)
		page.Items = append(page.Items, output.WorkItem{
			ID: output.Cell(id, 128), Title: output.Cell(deref(cp.Title), 160), Status: output.Cell(deref(cp.Status), 20),
			Context: output.Cell(campaignDates(cp), 32), Open: workReader(c, id, GetCampaign),
		})
	}
	return page
}

func campaignProgress(findings []models.ModelsFindingProgress) string {
	var backlog, progress, resolved, prs, tickets int
	for _, f := range findings {
		switch f.Status {
		case models.ModelsFindingStatusBacklog:
			backlog++
		case models.ModelsFindingStatusInProgress:
			progress++
		case models.ModelsFindingStatusResolved:
			resolved++
		}
		if f.HasOpenAutoFixPR != nil && *f.HasOpenAutoFixPR {
			prs++
		}
		if f.HasOpenTicket != nil && *f.HasOpenTicket {
			tickets++
		}
	}
	s := fmt.Sprintf("%s · %d backlog · %d in progress · %d resolved", plural(len(findings), "mapped finding"), backlog, progress, resolved)
	if other := len(findings) - backlog - progress - resolved; other > 0 {
		s += fmt.Sprintf(" · %d other", other)
	}
	if prs > 0 {
		s += fmt.Sprintf("\n%s with an open autofix PR", plural(prs, "finding"))
	}
	if tickets > 0 {
		s += fmt.Sprintf("\n%s with an open ticket", plural(tickets, "finding"))
	}
	return s
}
