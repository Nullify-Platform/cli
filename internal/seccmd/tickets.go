package seccmd

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/output"
)

type ticket struct {
	id, title, url string
	priority       int
}

type ticketBatch struct {
	items   []ticket
	partial bool
}

type ticketSource struct {
	name string
	read func(context.Context) (ticketBatch, error)
}

func selectTicketSource(source string, key string) (ticketSource, error) {
	switch source {
	case "", "auto":
		if key == "" {
			return ticketSource{"GitHub", githubTickets}, nil
		}
	case "github":
		return ticketSource{"GitHub", githubTickets}, nil
	case "linear":
		if key == "" {
			return ticketSource{}, fmt.Errorf("set LINEAR_API_KEY to read your Linear tickets")
		}
	default:
		return ticketSource{}, fmt.Errorf("%w: choose auto, github or linear", ErrUsage)
	}
	return ticketSource{"Linear", func(ctx context.Context) (ticketBatch, error) { return linearTickets(ctx, key) }}, nil
}

func (s *Service) tickets(ctx context.Context, line string) (Result, error) {
	a, err := parseArgs(line, nil, []string{"source"})
	if err != nil {
		return Result{}, err
	}
	if len(a.positionals) > 0 {
		return Result{}, fmt.Errorf("%w: use /tickets [--source auto|linear|github]", ErrUsage)
	}
	source, err := selectTicketSource(a.flags["source"], os.Getenv("LINEAR_API_KEY"))
	if err != nil {
		return Result{}, err
	}
	page, err := source.page(ctx)
	if err != nil {
		return Result{}, err
	}
	return Result{Work: page, Text: page.Text}, nil
}

func (s ticketSource) page(ctx context.Context) (*output.WorkPage, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	batch, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(batch.items, func(a, b ticket) int { return a.priority - b.priority })
	scope := s.name + " · assigned to me"
	if batch.partial {
		scope += " · partial results"
	}
	page := &output.WorkPage{Title: "Priority tickets", Scope: scope, Unpaged: true, Number: 1, Empty: "No urgent or high tickets assigned to you.",
		Load: func(ctx context.Context, _ int, _ string) (*output.WorkPage, error) { return s.page(ctx) },
	}
	var b strings.Builder
	b.WriteString(scope)
	for _, item := range batch.items {
		priority := "High"
		if item.priority == 1 {
			priority = "Urgent"
		}
		id, title, url := output.Cell(item.id, 128), output.Cell(item.title, 220), output.Cell(item.url, 512)
		detail := fmt.Sprintf("%s · %s\n%s\n%s", priority, id, title, url)
		fmt.Fprintf(&b, "\n%s", detail)
		page.Items = append(page.Items, output.WorkItem{ID: id, Title: title, Status: priority, Context: s.name + " · " + id,
			Open: func(context.Context) (string, error) { return detail, nil },
		})
	}
	if len(page.Items) == 0 {
		fmt.Fprintf(&b, "\n%s", page.Empty)
	}
	page.Text = b.String()
	return page, nil
}

var githubPriorities = [][]string{
	{"urgent", "critical", "p0", "priority: urgent", "priority: critical", "priority: p0"},
	{"high", "p1", "priority: high", "priority: p1"},
}

func githubTickets(ctx context.Context) (ticketBatch, error) {
	var labels []string
	for _, group := range githubPriorities {
		for _, label := range group {
			labels = append(labels, fmt.Sprintf("%q", label))
		}
	}
	result, err := searchGitHub(ctx, Page{1, 100}, "is:open is:issue assignee:@me label:"+strings.Join(labels, ","))
	if err != nil {
		return ticketBatch{}, err
	}

	batch := ticketBatch{partial: result.Incomplete || result.Total > len(result.Items)}
	for _, issue := range result.Items {
		for i, group := range githubPriorities {
			if slices.ContainsFunc(issue.Labels, func(l githubLabel) bool { return slices.Contains(group, strings.ToLower(l.Name)) }) {
				batch.items = append(batch.items, ticket{id: githubItemID(issue.URL, "issues"), title: issue.Title, url: issue.URL, priority: i + 1})
				break
			}
		}
	}
	return batch, nil
}
