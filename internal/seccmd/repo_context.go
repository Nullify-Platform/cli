package seccmd

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/output"
)

type repoSummary struct {
	Repository string        `json:"repository"`
	Branch     string        `json:"defaultBranch,omitempty"`
	Commit     string        `json:"commitSha,omitempty"`
	Generated  string        `json:"generatedAt,omitempty"`
	Summary    string        `json:"summary,omitempty"`
	Truncated  bool          `json:"truncated"`
	Projects   []repoProject `json:"projects"`
	Accounts   []string      `json:"cloudAccounts"`
}

type repoProject struct {
	Name        string   `json:"name"`
	Path        string   `json:"path,omitempty"`
	Description string   `json:"description,omitempty"`
	Languages   []string `json:"languages,omitempty"`
}

func (s *Service) repositoryContext(ctx context.Context, line string) (Result, error) {
	repo := strings.TrimSpace(line)
	if repo == "" {
		repo = s.deps.Repo()
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := RepositoryContext(ctx, c, repo)
	return Result{Text: v.Text, Work: v.work}, err
}

// RepositoryContext summarizes a single enrolled repository and its linked accounts.
func RepositoryContext(ctx context.Context, c *api.Client, repo string) (View, error) {
	if repo == "" || strings.ContainsAny(repo, " *?#\\\t\n") || safeCell(repo, 512) != repo {
		return View{}, fmt.Errorf("%w: specify a monitored repository as owner/name", ErrUsage)
	}
	for part := range strings.SplitSeq(repo, "/") {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "@:%") {
			return View{}, fmt.Errorf("%w: invalid repository name", ErrUsage)
		}
	}
	r, found, err := monitoredRepository(ctx, c, repo)
	if err != nil {
		return View{}, err
	}
	if !found {
		return View{}, fmt.Errorf("%w: no unique monitored repository, check owner/name", ErrUsage)
	}
	if !contextID.MatchString(r.RepositoryID) {
		return View{}, fmt.Errorf("%w: invalid repository ID", ErrUnreadableResponse)
	}
	out, err := c.GetContextRepositoriesRepositoryId(ctx, api.GetContextRepositoriesRepositoryIdInput{
		RepositoryID: r.RepositoryID, PreferURL: new(true),
	})
	if err != nil {
		return View{}, fmt.Errorf("read repository context: %w", err)
	}
	snapshot := &repoSnapshot{Repository: &out.Repository}
	if url := value(out.URL); url != "" {
		snapshot, err = readSnapshot(ctx, url, instance.IsSelfHosted(strings.TrimPrefix(c.BaseURL, "https://")), nil)
		if err != nil {
			return View{}, err
		}
	}
	summary := summarizeRepo(r, snapshot.Repository)
	summary.Commit = safeCell(snapshot.Commit, 64)
	if summary.Generated == "" {
		summary.Generated = safeCell(snapshot.Metadata.Generated, 64)
	}
	return summary.view(c)
}

func summarizeRepo(r models.ModelsRepositoryPublic, data *models.RepocontextRepoContext) repoSummary {
	s := repoSummary{
		Repository: safeCell(r.Owner+"/"+r.Repository, 512), Branch: safeCell(value(r.DefaultBranch), 96),
		Projects: []repoProject{}, Accounts: []string{},
	}
	if data.IsInitializedOnly != nil && *data.IsInitializedOnly {
		return s
	}
	if data.Metadata != nil {
		s.Generated = safeCell(value(data.Metadata.GeneratedAt), 64)
	}
	description := value(data.Description)
	if info := data.ContextSummary; info != nil {
		description = cmp.Or(value(info.TechnicalSummary), value(info.ExecutiveSummary), description)
	}
	s.Summary = safeCell(description, 900)
	s.Truncated = data.IsTruncatedAnalysis != nil && *data.IsTruncatedAnalysis
	seen := map[string]bool{}
	for _, a := range data.CloudAccounts {
		id := value(a.AccountID)
		if !contextID.MatchString(id) || safeCell(id, 256) != id || seen[id] {
			continue
		}
		seen[id] = true
		if len(s.Accounts) >= 20 {
			s.Truncated = true
			break
		}
		s.Accounts = append(s.Accounts, id)
	}
	for _, p := range data.Projects {
		if len(s.Projects) >= 30 {
			s.Truncated = true
			break
		}
		project := repoProject{
			Name: safeCell(cmp.Or(value(p.Name), value(p.PathPrefix), "Project"), 100),
			Path: safeCell(value(p.PathPrefix), 160), Description: safeCell(value(p.Description), 400),
		}
		for _, lang := range p.Languages[:min(len(p.Languages), 8)] {
			project.Languages = append(project.Languages, safeCell(string(lang), 32))
		}
		s.Projects = append(s.Projects, project)
	}
	return s
}

func (s repoSummary) view(c *api.Client) (View, error) {
	page := &output.WorkPage{
		Title: "Repository · " + s.Repository, Number: 1, Unpaged: true,
		Empty: "No project or cloud context available yet.",
		Scope: plural(len(s.Projects), "project") + " · " + plural(len(s.Accounts), "cloud account"),
	}
	if s.Truncated {
		page.Scope = "Partial · " + page.Scope
	}
	if s.Branch != "" {
		page.Scope += " · " + s.Branch
	}
	if s.Commit != "" {
		page.Scope += " · " + prefix(s.Commit, 10)
	}
	if s.Generated != "" {
		page.Scope += " · " + s.Generated
	}
	var text strings.Builder
	fmt.Fprintf(&text, "%s\n%s", page.Title, page.Scope)
	if s.Summary != "" {
		fmt.Fprintf(&text, "\n\n%s", s.Summary)
		page.Items = append(page.Items, output.WorkItem{
			Title: s.Summary, Status: "Overview", Context: "Read the repository summary",
			Open: func(ctx context.Context) (string, error) { return s.Summary, ctx.Err() },
		})
	}
	for _, id := range s.Accounts {
		fmt.Fprintf(&text, "\nCloud · %s", id)
		page.Items = append(page.Items, output.WorkItem{
			ID: id, Status: "Network", Title: id, Context: "/network " + id,
			Browse: func(ctx context.Context) (*output.WorkPage, error) {
				v, err := CloudNetwork(ctx, c, id)
				return v.work, err
			},
		})
	}
	for _, p := range s.Projects {
		stack := strings.Join(p.Languages, ", ")
		detail := strings.TrimSpace(strings.Join([]string{p.Name, p.Path, stack, "", p.Description}, "\n"))
		fmt.Fprintf(&text, "\n\n%s", detail)
		page.Items = append(page.Items, output.WorkItem{
			ID: p.Path, Status: "Project", Title: p.Name, Context: stack,
			Open: func(ctx context.Context) (string, error) { return detail, ctx.Err() },
		})
	}
	if len(page.Items) == 0 {
		fmt.Fprintf(&text, "\n%s", page.Empty)
	}
	page.Text = text.String()
	page.Load = func(ctx context.Context, _ int, _ string) (*output.WorkPage, error) {
		v, err := RepositoryContext(ctx, c, s.Repository)
		return v.work, err
	}
	v, err := newView(s, page.Text)
	v.work = page
	return v, err
}
