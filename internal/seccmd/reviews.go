package seccmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/output"
)

type githubLabel struct {
	Name string `json:"name"`
}

func githubItemID(url, kind string) string {
	_, path, _ := strings.Cut(url, "://")
	_, path, _ = strings.Cut(path, "/")
	return strings.Replace(path, "/"+kind+"/", "#", 1)
}

type githubSearch struct {
	Total      int  `json:"total_count"`
	Incomplete bool `json:"incomplete_results"`
	Items      []struct {
		Title string `json:"title"`
		URL   string `json:"html_url"`
		User  struct {
			Login string `json:"login"`
		} `json:"user"`
		Draft  bool          `json:"draft"`
		Labels []githubLabel `json:"labels,omitempty"`
	} `json:"items"`
}

// ListReviews reads open review requests for the active GitHub CLI user.
func ListReviews(ctx context.Context, p Page) (View, error) {
	result, err := searchGitHub(ctx, p, "is:pr is:open review-requested:@me")
	if err != nil {
		return View{}, err
	}
	return reviewView(p, result)
}

func searchGitHub(ctx context.Context, p Page, query string) (githubSearch, error) {
	if err := p.Validate(); err != nil {
		return githubSearch{}, err
	}
	if (p.Number-1)*p.Limit >= 1000 {
		return githubSearch{}, fmt.Errorf("%w: GitHub search returns only the first 1000 results", ErrUsage)
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	host := os.Getenv("GH_HOST")
	if host == "" {
		host = "github.com"
	}
	cmd := exec.CommandContext(ctx, "gh", "api", "--hostname", host, "-X", "GET", "search/issues",
		"-f", "q="+query, "-f", "sort=updated", "-f", "order=desc",
		"-F", "page="+strconv.Itoa(p.Number), "-F", "per_page="+strconv.Itoa(p.Limit))
	cmd.Dir, _ = os.UserHomeDir()
	cmd.Env = append(os.Environ(), "GH_PROMPT_DISABLED=1")
	data, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return githubSearch{}, ctx.Err()
		}
		if errors.Is(err, exec.ErrNotFound) {
			return githubSearch{}, fmt.Errorf("install GitHub CLI (gh) and run gh auth login: %w", err)
		}
		return githubSearch{}, fmt.Errorf("GitHub search failed, check gh auth status and GitHub API limits: %w", err)
	}
	var result githubSearch
	if err := json.Unmarshal(data, &result); err != nil {
		return githubSearch{}, fmt.Errorf("decode GitHub search: %w", err)
	}
	if result.Items == nil {
		return githubSearch{}, fmt.Errorf("GitHub search returned no item list")
	}
	return result, nil
}

func reviewView(p Page, result githubSearch) (View, error) {
	scope := fmt.Sprintf("GitHub · %d requested", result.Total)
	if result.Incomplete {
		scope += " · partial results"
	}
	if result.Total > 1000 {
		scope += " · first 1000 only"
	}
	page := &output.WorkPage{
		Title: "PR reviews", Scope: scope, Number: p.Number, More: p.Number*p.Limit < min(1000, result.Total),
		Empty: "No requests on this page.",
		Load: func(ctx context.Context, n int, _ string) (*output.WorkPage, error) {
			v, err := ListReviews(ctx, Page{n, p.Limit})
			return v.work, err
		},
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s · page %d", scope, p.Number)
	for _, pr := range result.Items {
		url := output.Cell(pr.URL, 512)
		id := githubItemID(url, "pull")
		title := output.Cell(pr.Title, 200)
		author := "@" + output.Cell(pr.User.Login, 80)
		if pr.Draft {
			author += " · draft"
		}
		detail := fmt.Sprintf("%s · %s\n%s\n%s", id, author, title, url)
		fmt.Fprintf(&b, "\n%s", detail)
		page.Items = append(page.Items, output.WorkItem{ID: id, Title: title, Status: id, Context: author,
			Open: func(context.Context) (string, error) { return detail, nil },
		})
	}
	if len(page.Items) == 0 {
		fmt.Fprintf(&b, "\n%s", page.Empty)
	}
	page.Text = b.String()
	v, err := newView(result, page.Text)
	v.work = page
	return v, err
}
