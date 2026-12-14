package seccmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/scanfile"
)

const searchLimit = 5

type searchHit struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Text     string `json:"text"`
	Location string `json:"location,omitempty"`
}

type searchSection struct {
	Source  string      `json:"source"`
	Results []searchHit `json:"results"`
	Error   string      `json:"error,omitempty"`
}

func (s *Service) search(ctx context.Context, line string) (Result, error) {
	source := "all"
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "--") {
		flag, rest, _ := strings.Cut(line, " ")
		key, val, inline := strings.Cut(flag, "=")
		if key != "--source" {
			return Result{}, fmt.Errorf("%w: /search [--source name] <query>", ErrUsage)
		}
		if !inline {
			val, rest, _ = strings.Cut(strings.TrimSpace(rest), " ")
		}
		source, line = val, rest
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := searchView(ctx, c, line, source, "All")
	return Result{Text: v.Text, Work: v.work}, err
}

// Search reads matches from the four default indexes.
func Search(ctx context.Context, c *api.Client, query string) (View, error) {
	return SearchSource(ctx, c, query, "all")
}

// SearchSource searches only the selected index. Tickets require an explicit request.
func SearchSource(ctx context.Context, c *api.Client, query, source string) (View, error) {
	return searchView(ctx, c, query, source, "")
}

func searchView(ctx context.Context, c *api.Client, query, source, tab string) (View, error) {
	query = strings.TrimSpace(query)
	if utf8.RuneCountInString(query) < 3 || len(query) > 512 {
		return View{}, fmt.Errorf("%w: enter a search with at least 3 characters and at most 512 bytes", ErrUsage)
	}
	if len(scanfile.Find(query)) > 0 || output.RedactSignedURLs(query) != query {
		return View{}, fmt.Errorf("%w: remove credentials from the search", ErrUsage)
	}

	type searchIndex struct {
		name string
		read func(context.Context, *api.Client, string) ([]searchHit, error)
	}
	sources := []searchIndex{
		{"Memories", searchMemories},
		{"Assets", searchAssets},
		{"Findings", searchFindings},
		{"Documents", searchDocuments},
	}
	if source == "tickets" {
		sources = []searchIndex{{"Tickets", searchTickets}}
	} else if source != "all" {
		sources = slices.DeleteFunc(sources, func(index searchIndex) bool { return strings.ToLower(index.name) != source })
		if len(sources) == 0 {
			return View{}, fmt.Errorf("%w: choose all, memories, assets, findings, documents or tickets", ErrUsage)
		}
	}
	sections := make([]searchSection, len(sources))
	var wg sync.WaitGroup
	for i, source := range sources {
		wg.Go(func() {
			section := searchSection{Source: source.name, Results: []searchHit{}}
			hits, err := source.read(ctx, c, query)
			if err != nil {
				section.Error = "Unavailable"
				var e *apierror.APIError
				if errors.As(err, &e) {
					section.Error = fmt.Sprintf("Unavailable (HTTP %d)", e.StatusCode)
					if e.IsPermissionDenied() {
						section.Error = "Permission denied"
					}
				}
			} else {
				section.Results = append(section.Results, hits...)
			}
			sections[i] = section
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return View{}, err
	}

	var b strings.Builder
	available := 0
	for _, section := range sections {
		if section.Error != "" {
			fmt.Fprintf(&b, "%s · %s\n", section.Source, section.Error)
			continue
		}
		available++
		fmt.Fprintf(&b, "%s · %d\n", section.Source, len(section.Results))
		for _, hit := range section.Results {
			fmt.Fprintf(&b, "  [%s] %s (%s)\n", hit.Kind, hit.Text, hit.ID)
			if hit.Location != "" {
				fmt.Fprintf(&b, "    %s\n", hit.Location)
			}
		}
	}
	if available == 0 {
		return View{}, fmt.Errorf("%w: %s", errSearchUnavailable, strings.TrimSpace(b.String()))
	}
	v, err := newView(sections, strings.TrimSpace(b.String()))
	if err != nil {
		return View{}, err
	}
	if tab != "" {
		results := searchResults{sections: sections, text: v.Text, query: query, source: source, client: c}
		v.work = results.page(tab)
	}
	return v, nil
}

func safeCell(s string, limit int) string {
	safe, _ := scanfile.Redact(s)
	return output.Cell(safe, limit)
}

func hit(id, kind, text string) searchHit {
	width := 320
	if kind == "code_location" {
		width = 1024
	}
	return searchHit{ID: safeCell(id, 128), Kind: safeCell(kind, 128), Text: safeCell(text, width)}
}

func searchMemories(ctx context.Context, c *api.Client, q string) ([]searchHit, error) {
	out, err := c.CreateContextMemoriesSearch(ctx, api.CreateContextMemoriesSearchInput{Query: q, Limit: new(searchLimit)})
	if err != nil {
		return nil, err
	}
	var hits []searchHit
	for _, r := range out.Results[:min(searchLimit, len(out.Results))] {
		m := r.Memory
		hits = append(hits, hit(value(m.ID), value(m.MemoryType), value(m.Content)))
	}
	return hits, nil
}

func searchAssets(ctx context.Context, c *api.Client, q string) ([]searchHit, error) {
	out, err := c.ListContextAssetGraphRetrieve(ctx, api.ListContextAssetGraphRetrieveInput{Q: &q, MaxResults: new(searchLimit)})
	if err != nil {
		return nil, err
	}
	var hits []searchHit
	for _, r := range out.Results[:min(searchLimit, len(out.Results))] {
		hits = append(hits, hit(value(r.NodeID), value(r.NodeKind), cmp.Or(value(r.Text), value(r.Name))))
	}
	return hits, nil
}

func searchFindings(ctx context.Context, c *api.Client, q string) ([]searchHit, error) {
	out, err := c.CreateAdminFindings(ctx, api.CreateAdminFindingsInput{Query: models.ModelsUnifiedFindingsQuery{Search: &q, Page: new(1), PageSize: new(searchLimit)}})
	if err != nil {
		return nil, err
	}
	var hits []searchHit
	for _, r := range out.Findings[:min(searchLimit, len(out.Findings))] {
		hits = append(hits, hit(r.ID, string(r.Type), strings.Join([]string{string(r.Severity), cmp.Or(r.AiTitle, r.Title), r.Repository, r.FilePath, r.Host}, " ")))
	}
	return hits, nil
}

func searchDocuments(ctx context.Context, c *api.Client, q string) ([]searchHit, error) {
	out, err := c.CreateContextVaultSearch(ctx, api.CreateContextVaultSearchInput{Query: q, Limit: new(searchLimit)})
	if err != nil {
		return nil, err
	}
	var hits []searchHit
	for _, r := range out.Results[:min(searchLimit, len(out.Results))] {
		h := hit(r.DocumentID, r.FileName, r.Text)
		h.Location = strings.Join(nonemptyRanges(r.StartPage, r.EndPage, r.StartLine, r.EndLine), " · ")
		hits = append(hits, h)
	}
	return hits, nil
}

func value[T ~string](v *T) string {
	if v == nil {
		return ""
	}
	return string(*v)
}

func nonemptyRanges(firstPage, lastPage, firstLine, lastLine *int) []string {
	var ranges []string
	add := func(unit string, first, last *int) {
		if first == nil || *first < 1 {
			return
		}
		if last != nil && *last > *first {
			ranges = append(ranges, fmt.Sprintf("%ss %d–%d", unit, *first, *last))
		} else {
			ranges = append(ranges, fmt.Sprintf("%s %d", unit, *first))
		}
	}
	add("Page", firstPage, lastPage)
	add("Line", firstLine, lastLine)
	return ranges
}

func searchTickets(ctx context.Context, c *api.Client, q string) ([]searchHit, error) {
	out, err := c.ListAdminTicketingTickets(ctx, api.ListAdminTicketingTicketsInput{Q: &q, Limit: new(int32(searchLimit))})
	if err != nil {
		return nil, err
	}
	var hits []searchHit
	for _, r := range out.Tickets[:min(len(out.Tickets), searchLimit)] {
		title := strings.Join([]string{value(r.TicketIdentifier), value(r.TicketStatus), value(r.TicketTitle)}, " ")
		h := hit(value(r.ID), value(r.Platform), title)
		if id := value(r.FindingID); id != "" {
			h.Location = "Finding " + safeCell(id, 128)
		}
		hits = append(hits, h)
	}
	return hits, nil
}
