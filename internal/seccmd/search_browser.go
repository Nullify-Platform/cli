package seccmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
)

type searchResults struct {
	sections            []searchSection
	text, query, source string
	client              *api.Client
}

func (r searchResults) page(tab string) *output.WorkPage {
	if len(r.sections) == 1 {
		tab = r.sections[0].Source
	}
	page := &output.WorkPage{
		Title: "Search · " + tab, Text: r.text, State: tab, Number: 1, Unpaged: true,
		Empty: "No matches. Try a different phrase.",
	}
	var counts []string
	for i, section := range r.sections {
		if len(r.sections) > 1 {
			switch {
			case tab == "All":
				page.NextState = r.sections[0].Source
			case tab == section.Source && i+1 < len(r.sections):
				page.NextState = r.sections[i+1].Source
			case tab == section.Source:
				page.NextState = "All"
			}
		}
		if tab != "All" && tab != section.Source {
			continue
		}
		if section.Error != "" {
			counts = append(counts, section.Source+" · "+section.Error)
			if tab != "All" {
				page.Empty = section.Error
			}
			continue
		}
		counts = append(counts, fmt.Sprintf("%s %d", section.Source, len(section.Results)))
	}
	page.Scope = strings.Join(counts, "   ")
	if tab != "All" {
		page.Scope = safeCell(r.query, 120)
	}
	for rank := range searchLimit {
		for _, section := range r.sections {
			if (tab == "All" || tab == section.Source) && rank < len(section.Results) {
				h := section.Results[rank]
				item := h.item(section.Source)
				if tab != "All" && h.Kind != "" {
					item.Status = h.Kind
				}
				page.Items = append(page.Items, item)
			}
		}
	}
	page.Load = func(ctx context.Context, _ int, state string) (*output.WorkPage, error) {
		if state != tab {
			return r.page(state), ctx.Err()
		}
		v, err := searchView(ctx, r.client, r.query, r.source, state)
		return v.work, err
	}
	return page
}

func (h searchHit) item(source string) output.WorkItem {
	contextLine := h.Kind
	if h.Location != "" {
		contextLine += " · " + h.Location
	}
	return output.WorkItem{
		ID: h.ID, Status: source, Title: h.Text, Context: contextLine,
		Open: func(ctx context.Context) (string, error) {
			detail := source + " · " + contextLine + "\n" + h.ID + "\n\n" + h.Text
			return detail, ctx.Err()
		},
	}
}
