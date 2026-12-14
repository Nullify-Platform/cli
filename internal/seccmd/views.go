package seccmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/output"
)

// maxListRows bounds the rows of a list view.
const maxListRows = 10

// View is the result of a read-only view: the server response for JSON output and the text for a person.
type View struct {
	work *output.WorkPage
	Data json.RawMessage
	Text string
}

func newView(v any, text string) (View, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return View{}, err
	}
	return View{Data: data, Text: text}, nil
}

// noArgs runs view for a command that takes no arguments.
func (s *Service) noArgs(ctx context.Context, line, usage string, view func(context.Context, *api.Client) (View, error)) (Result, error) {
	if strings.TrimSpace(line) != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, usage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := view(ctx, c)
	return Result{Text: v.Text}, err
}

// more says how many rows a list did not show.
func more(b *strings.Builder, shown, total int, how string) {
	if total > shown {
		fmt.Fprintf(b, "%d more. %s\n", total-shown, how)
	}
}

// Threats lists the latest threat investigations.
func (s *Service) Threats(ctx context.Context, line string) (Result, error) {
	return s.noArgs(ctx, line, "/threats", ThreatInvestigations)
}

// ThreatInvestigations reads the latest threat investigations.
func ThreatInvestigations(ctx context.Context, c *api.Client) (View, error) {
	out, err := c.ListManagerThreatInvestigations(ctx, api.ListManagerThreatInvestigationsInput{Limit: new(maxListRows)})
	if err != nil {
		return View{}, fmt.Errorf("list threat investigations: %w", err)
	}
	var list struct {
		Total                int `json:"total"`
		ThreatInvestigations []struct {
			ID           string                           `json:"id"`
			Status       string                           `json:"status"`
			Keywords     string                           `json:"keywords"`
			GeneralInfo  struct{ Title, Severity string } `json:"generalInfo"`
			ClientImpact struct {
				AffectedRepoCount int `json:"affectedRepoCount"`
			} `json:"clientImpact"`
		} `json:"threatInvestigations"`
	}
	if err := reshape(out, &list); err != nil {
		return View{}, err
	}
	rows := list.ThreatInvestigations[:min(len(list.ThreatInvestigations), maxListRows)]

	var b strings.Builder
	if len(rows) == 0 {
		b.WriteString("No threat investigations.")
		return newView(out, b.String())
	}
	fmt.Fprintf(&b, "%d threat investigations, latest first:\n", list.Total)
	for _, t := range rows {
		title := t.GeneralInfo.Title
		if title == "" {
			title = t.Keywords
		}
		fmt.Fprintf(&b, "%s  %-13s %-8s %s  (%d affected repositories)\n", output.Cell(t.ID, 26), output.Cell(t.Status, 13),
			output.Cell(t.GeneralInfo.Severity, 8), output.Cell(title, 90), t.ClientImpact.AffectedRepoCount)
	}
	more(&b, len(rows), list.Total, "nullify threat list --limit 100 lists more.")
	return newView(out, strings.TrimRight(b.String(), "\n"))
}

// SBOM shows the projects of the repository of the working directory that have a software bill of materials.
func (s *Service) SBOM(ctx context.Context, line string) (Result, error) {
	if strings.TrimSpace(line) != "" {
		return Result{}, fmt.Errorf("%w: /sbom", ErrUsage)
	}
	repo := s.deps.Repo()
	if repo == "" {
		return Result{Text: "No git remote here. Run /sbom inside a clone of a monitored repository, or use nullify sbom get --repository-id."}, nil
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	r, monitored, err := monitoredRepository(ctx, c, repo)
	if err != nil {
		return Result{}, err
	}
	if !monitored {
		return Result{Text: notMonitored(output.Cell(repo, 0), "So there is no SBOM for it.")}, nil
	}

	tree, err := c.ListContextSbomsTree(ctx, api.ListContextSbomsTreeInput{})
	if err != nil {
		return Result{}, fmt.Errorf("list SBOMs: %w", err)
	}
	return Result{Text: sbomText(repo, r.RepositoryID, tree)}, nil
}

func sbomText(repo, repoID string, tree *models.EndpointsGetSBOMTreeOutput) string {
	var b strings.Builder
	for _, r := range tree.Repositories {
		if r.RepositoryID != repoID {
			continue
		}
		projects := slices.DeleteFunc(slices.Clone(r.Projects), func(p models.ModelsSBOMProject) bool { return p.Superseded != nil && *p.Superseded })
		fmt.Fprintf(&b, "SBOM of %s: %s", output.Cell(repo, 0), plural(len(projects), "project"))
		if r.LatestCommit != nil && r.LatestStoredAt != nil {
			fmt.Fprintf(&b, ", latest at commit %s on %s", prefix(*r.LatestCommit, 12), prefix(*r.LatestStoredAt, 10))
		}
		b.WriteString(".\n")
		for _, p := range projects[:min(len(projects), maxListRows)] {
			name := p.ProjectID
			if p.ProjectName != nil && *p.ProjectName != "" {
				name = *p.ProjectName
			}
			fmt.Fprintf(&b, "- %s (%d commits with an SBOM)\n", output.Cell(name, 80), len(p.Commits))
		}
		more(&b, min(len(projects), maxListRows), len(projects), "")
		b.WriteString("nullify sbom get downloads the documents.")
		return b.String()
	}
	return fmt.Sprintf("%s has no SBOM yet. Nullify makes one when it scans the dependencies of the repository.", output.Cell(repo, 0))
}

// Pentest shows the latest pentests, or with an application ID the readiness check and the estimate of a pentest of
// that application. It never requests a pentest.
func (s *Service) Pentest(ctx context.Context, line string) (Result, error) {
	words := strings.Fields(line)
	if len(words) > 1 {
		return Result{}, fmt.Errorf("%w: /pentest [application id]", ErrUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	if len(words) == 1 {
		text, err := pentestReadiness(ctx, c, words[0])
		return Result{Text: text}, err
	}
	text, err := recentPentests(ctx, c)
	return Result{Text: text}, err
}

const pentestRequestHint = "To request a pentest, use the Pentests page of the Nullify dashboard."

func recentPentests(ctx context.Context, c *api.Client) (string, error) {
	scans, err := c.ListDastPentestScans(ctx, api.ListDastPentestScansInput{Limit: new(maxListRows)})
	if err != nil {
		return "", fmt.Errorf("list pentests: %w", err)
	}

	var b strings.Builder
	rows := scans.Scans[:min(len(scans.Scans), maxListRows)]
	if len(rows) == 0 {
		b.WriteString("No pentests yet.\n")
	} else {
		fmt.Fprintf(&b, "%d pentests, latest first:\n", scans.TotalCount)
	}
	for _, sc := range rows {
		app := sc.AppID
		if sc.AppName != nil && *sc.AppName != "" {
			app = *sc.AppName
		}
		started := ""
		if sc.StartTime != nil {
			started = *sc.StartTime
		}
		fmt.Fprintf(&b, "%s  %-10s %3d%%  %s  started %s, %s\n", output.Cell(sc.ID, 26), output.Cell(string(sc.Status), 10), sc.Progress,
			output.Cell(app, 60), prefix(started, 10), plural(len(sc.FindingIds), "finding"))
	}
	more(&b, len(rows), scans.TotalCount, "")
	b.WriteString("Run /pentest <application id> for the readiness and estimate of an application. " + pentestRequestHint)
	return b.String(), nil
}

func pentestReadiness(ctx context.Context, c *api.Client, appID string) (string, error) {
	_, err := c.GetDastPentestApplicationsApplicationId(ctx, api.GetDastPentestApplicationsApplicationIdInput{ApplicationID: appID})
	var apiErr *apierror.APIError
	if errors.As(err, &apiErr) && apiErr.IsNotFound() {
		return fmt.Sprintf("No pentest application has the ID %s. Run /pentest to see the recent pentests and their applications.", output.Cell(appID, 40)), nil
	}
	if err != nil {
		return "", fmt.Errorf("read pentest application %s: %w", output.Cell(appID, 40), err)
	}

	estimate, err := c.ListDastPentestApplicationsApplicationIdEstimate(ctx, api.ListDastPentestApplicationsApplicationIdEstimateInput{ApplicationID: appID})
	if err != nil {
		return "", fmt.Errorf("read the pentest estimate of %s: %w", output.Cell(appID, 40), err)
	}
	latest, err := c.ListDastPentestApplicationsApplicationIdPreflightLatest(ctx, api.ListDastPentestApplicationsApplicationIdPreflightLatestInput{ApplicationID: appID})
	if err != nil {
		return "", fmt.Errorf("read the pentest readiness check of %s: %w", output.Cell(appID, 40), err)
	}

	var b strings.Builder
	e := estimate.Estimate
	fmt.Fprintf(&b, "Pentest estimate for %s: about %d minutes and US$%.2f of AI cost (%s confidence, from %s, %d earlier runs).\n",
		output.Cell(appID, 40), e.DurationSeconds/60, float64(e.LlmCostUsdCents)/100, output.Cell(string(e.Confidence), 20), output.Cell(string(e.Source), 20), e.BasedOnHistoricalRuns)
	if p := latest.Preflight; p == nil {
		b.WriteString("No readiness check has run for this application.\n")
	} else {
		fmt.Fprintf(&b, "Latest readiness check: %s, started %s", output.Cell(string(p.RunStatus), 20), prefix(p.StartTime, 10))
		if p.FailureReason != nil && *p.FailureReason != "" {
			fmt.Fprintf(&b, ", failed: %s", output.Cell(*p.FailureReason, 200))
		}
		if latest.Stale != nil && *latest.Stale {
			b.WriteString(". The application changed since, so the check is out of date")
		}
		b.WriteString(".\n")
	}
	b.WriteString(pentestRequestHint)
	return b.String(), nil
}

// GetCampaign reads one campaign.
func GetCampaign(ctx context.Context, c *api.Client, id string) (View, error) {
	out, err := c.GetManagerCampaignsCampaignId(ctx, api.GetManagerCampaignsCampaignIdInput{CampaignID: id})
	if err != nil {
		return View{}, fmt.Errorf("read campaign %s: %w", output.Cell(id, 40), err)
	}
	if out.Campaign == nil {
		return View{}, fmt.Errorf("%w: campaign %s has no campaign field", ErrUnreadableResponse, output.Cell(id, 40))
	}
	cp := *out.Campaign
	if id == "" || deref(cp.ID) != id {
		return View{}, fmt.Errorf("%w: unexpected campaign ID", ErrUnreadableResponse)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s  %s  %s\n", output.Cell(deref(cp.Title), 160), output.Cell(deref(cp.ID), 26), output.Cell(deref(cp.Status), 20), campaignDates(cp))
	if len(out.MappedFindings) > 0 {
		b.WriteString("\n")
		fmt.Fprintln(&b, campaignProgress(out.MappedFindings))
		b.WriteString("\n")
	}
	for _, text := range []*string{cp.Summary, cp.Description} {
		if deref(text) != "" {
			fmt.Fprintf(&b, "%s\n", output.Cell(*text, 600))
		}
	}
	return newView(out, strings.TrimRight(b.String(), "\n"))
}

func campaignDates(cp models.ModelsCampaign) string {
	switch {
	case cp.NoEndDate != nil && *cp.NoEndDate:
		return "no end date"
	case deref(cp.EndDate) != "":
		return "ends " + prefix(*cp.EndDate, 10)
	}
	return ""
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Memories lists the memories of the organisation, or searches them when a query is given.
func (s *Service) Memories(ctx context.Context, line string) (Result, error) {
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := ReadMemories(ctx, c, strings.TrimSpace(line))
	return Result{Text: v.Text}, err
}

// ReadMemories lists the latest memories of the organisation, or the memories that match query.
func ReadMemories(ctx context.Context, c *api.Client, query string) (View, error) {
	var rows []memory
	var data any
	if query == "" {
		out, err := c.ListContextMemories(ctx, api.ListContextMemoriesInput{Limit: new(maxListRows), IsLatest: new(true)})
		if err != nil {
			return View{}, fmt.Errorf("list memories: %w", err)
		}
		if err := reshape(out.Memories, &rows); err != nil {
			return View{}, err
		}
		data = out
	} else {
		out, err := c.CreateContextMemoriesSearch(ctx, api.CreateContextMemoriesSearchInput{Query: query, Limit: new(maxListRows)})
		if err != nil {
			return View{}, fmt.Errorf("search memories: %w", err)
		}
		var results []struct {
			Memory memory `json:"memory"`
		}
		if err := reshape(out.Results, &results); err != nil {
			return View{}, err
		}
		for _, r := range results {
			rows = append(rows, r.Memory)
		}
		data = out
	}

	var b strings.Builder
	switch {
	case len(rows) == 0 && query != "":
		fmt.Fprintf(&b, "No memories match %q.", output.Cell(query, 80))
	case len(rows) == 0:
		b.WriteString("Your organisation has no memories yet.")
	case query != "":
		fmt.Fprintf(&b, "Memories that match %q:\n", output.Cell(query, 80))
	default:
		b.WriteString("Latest memories:\n")
	}
	for _, m := range rows[:min(len(rows), maxListRows)] {
		fmt.Fprintf(&b, "- [%s] %s (%s, %s)\n", output.Cell(m.MemoryType, 20), output.Cell(m.Content, 200), output.Cell(m.ID, 50), prefix(m.CreatedAt, 10))
	}
	return newView(data, strings.TrimRight(b.String(), "\n"))
}

type memory struct {
	ID         string `json:"id"`
	Content    string `json:"content"`
	MemoryType string `json:"memoryType"`
	CreatedAt  string `json:"createdAt"`
}

// reshape copies the JSON form of in into out, to read the fields of a generated model as plain values.
func reshape(in, out any) error {
	data, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%w: %w", ErrUnreadableResponse, err)
	}
	return nil
}

// Integrations reads which integrations the organisation has connected. It shows no credentials.
func Integrations(ctx context.Context, c *api.Client) (View, error) {
	out, err := c.ListAdminIntegrationsCatalog(ctx, api.ListAdminIntegrationsCatalogInput{})
	if err != nil {
		return View{}, fmt.Errorf("list integrations: %w", err)
	}

	var rows []struct {
		Provider   string `json:"providerId"`
		Capability string `json:"capability"`
		Name       string `json:"displayName"`
		Category   string `json:"category"`
		Status     string `json:"status"`
	}
	if err := reshape(out.Connectors, &rows); err != nil {
		return View{}, err
	}

	// groups maps each connection status of the server to its line. Connected and not connected always show; a status
	// that the CLI does not know shows on the line "Other status" with the status.
	groups := map[string]string{
		"connected": "Connected", "needs_attention": "Needs attention", "error": "Failing", "pending": "Being connected",
		"disconnected": "Disconnected", "not_connected": "Not connected",
	}
	order := []string{"Connected", "Needs attention", "Failing", "Being connected", "Disconnected", "Not connected", "Other status"}
	byGroup := map[string][]string{}
	items := map[string][]output.WorkItem{}
	for _, cn := range rows {
		label := fmt.Sprintf("%s (%s)", output.Cell(cn.Name, 40), strings.ReplaceAll(output.Cell(cn.Category, 30), "_", " "))
		group, ok := groups[cn.Status]
		if !ok {
			group, label = "Other status", fmt.Sprintf("%s (%s, %s)", output.Cell(cn.Name, 40),
				strings.ReplaceAll(output.Cell(cn.Category, 30), "_", " "), output.Cell(cn.Status, 30))
		}
		byGroup[group] = append(byGroup[group], label)
		info := output.Cell(cn.Category, 40) + " · " + output.Cell(cn.Capability, 60)
		provider := strings.ToLower(cn.Provider)
		if cn.Status == "connected" && (provider == "jira" || provider == "asana") {
			info = "Find linked work with /search --source tickets <text>"
		}
		item := directoryItem(safeCell(cn.Provider, 64), safeCell(cn.Name, 80), group, info)
		if read := directory(provider); cn.Status == "connected" && provider != "" && read != nil {
			item.Context = "/integrations " + provider
			item.Browse = func(ctx context.Context) (*output.WorkPage, error) {
				v, err := read(ctx, c)
				return v.work, err
			}
		}
		items[group] = append(items[group], item)
	}
	scope := fmt.Sprintf("Connected %d   Needs attention %d   Failing %d", len(items["Connected"]), len(items["Needs attention"]), len(items["Failing"]))
	page := &output.WorkPage{Title: "Integrations", Scope: scope, Number: 1, Unpaged: true, Empty: "No integrations listed."}
	page.Load = func(ctx context.Context, _ int, _ string) (*output.WorkPage, error) {
		v, err := Integrations(ctx, c)
		return v.work, err
	}
	var lines []string
	for _, group := range order {
		page.Items = append(page.Items, items[group]...)
		if len(byGroup[group]) > 0 || group == "Connected" || group == "Not connected" {
			lines = append(lines, fmt.Sprintf("%s: %s", group, listOrNone(byGroup[group])))
		}
	}
	page.Text = strings.Join(lines, "\n")
	v, err := newView(rows, page.Text)
	v.work = page
	return v, err
}

// prefix returns the first n characters of s, safe for a terminal, for example the date of an RFC 3339 time.
func prefix(s string, n int) string {
	r := []rune(s)
	return output.Cell(string(r[:min(len(r), n)]), 0)
}

// plural returns n and the noun, with an s when n is not 1.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
