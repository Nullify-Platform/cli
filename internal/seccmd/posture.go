package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

// statusLineTimeout bounds the requests of the status line, so that a slow API does not hold the status line.
const statusLineTimeout = 5 * time.Second

// Posture is the number of open findings of a scope by priority.
type Posture struct {
	// Scope is the owner/name of the repository, or empty for the whole organisation.
	Scope string `json:"scope"`
	// Monitored is false when the organisation does not monitor the repository of Scope.
	Monitored bool `json:"monitored"`
	Open      int  `json:"open"`
	Urgent    int  `json:"urgent"`
	Important int  `json:"important"`
	PastSLA   int  `json:"pastSla"`
}

// postureCounts are the counts of a Posture and the filters that give them.
var postureCounts = []struct {
	set   func(*Posture, int)
	query func(*models.ModelsUnifiedFindingsQuery)
}{
	{func(p *Posture, n int) { p.Urgent = n }, func(q *models.ModelsUnifiedFindingsQuery) { q.PriorityLabel = []string{"URGENT"} }},
	{func(p *Posture, n int) { p.Important = n }, func(q *models.ModelsUnifiedFindingsQuery) { q.PriorityLabel = []string{"IMPORTANT"} }},
	{func(p *Posture, n int) { p.Open = n }, func(*models.ModelsUnifiedFindingsQuery) {}},
	{func(p *Posture, n int) { p.PastSLA = n }, func(q *models.ModelsUnifiedFindingsQuery) { q.PastSla = new(true) }},
}

// ReadPosture counts the open findings of the repository repo, or of the organisation when repo is empty. The counts
// cover triaged findings, as the findings search does.
func ReadPosture(ctx context.Context, c *api.Client, repo string) (Posture, error) {
	return readPosture(ctx, c, repo, len(postureCounts))
}

// readPosture reads the first n counts of postureCounts in parallel. When they are all zero it checks that the
// organisation monitors the repository.
func readPosture(ctx context.Context, c *api.Client, repo string, n int) (Posture, error) {
	p := Posture{Scope: repo, Monitored: true}
	counts := make([]int, n)
	g, gctx := errgroup.WithContext(ctx)
	for i, pc := range postureCounts[:n] {
		g.Go(func() error {
			q := models.ModelsUnifiedFindingsQuery{IsResolved: new(false), IsPushWorkflow: new(true), Page: new(1), PageSize: new(1)}
			if repo != "" {
				q.Repository = findings.RepositoryFilter(repo)
			}
			pc.query(&q)
			var err error
			counts[i], err = countFindings(gctx, c, q)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return Posture{}, err
	}
	sum := 0
	for i, pc := range postureCounts[:n] {
		pc.set(&p, counts[i])
		sum += counts[i]
	}

	if repo != "" && sum == 0 {
		_, monitored, err := monitoredRepository(ctx, c, repo)
		if err != nil {
			return Posture{}, err
		}
		p.Monitored = monitored
	}
	return p, nil
}

// countFindings returns the total that the findings search reports for q.
func countFindings(ctx context.Context, c *api.Client, q models.ModelsUnifiedFindingsQuery) (int, error) {
	body, err := c.CreateAdminFindingsRaw(ctx, q)
	if err != nil {
		return 0, fmt.Errorf("count findings: %w", err)
	}
	var out struct {
		Total *int `json:"total"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Total == nil {
		return 0, fmt.Errorf("%w: findings search has no total", ErrUnreadableResponse)
	}
	return *out.Total, nil
}

// Text returns the posture for a person to read, and says which scope it covers.
func (p Posture) Text() string {
	scope := "Organisation"
	if p.Scope != "" {
		scope = "Repository " + output.Cell(p.Scope, 0)
	}
	if !p.Monitored {
		return notMonitored(output.Cell(p.Scope, 0), "Add --all to count the whole organisation.")
	}
	return fmt.Sprintf("%s: %d open findings: %d urgent, %d important, %d past their SLA. Counts cover triaged findings.",
		scope, p.Open, p.Urgent, p.Important, p.PastSLA)
}

// Posture summarises the open findings of the repository of the working directory, or of the organisation with
// --all or outside a repository.
func (s *Service) Posture(ctx context.Context, line string) (Result, error) {
	a, err := parseArgs(line, []string{"all"}, nil)
	if err != nil || len(a.positionals) > 0 {
		return Result{}, fmt.Errorf("%w: /posture [--all]", ErrUsage)
	}
	repo := ""
	if a.flags["all"] == "" {
		repo = s.deps.Repo()
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	p, err := ReadPosture(ctx, c, repo)
	if err != nil {
		return Result{}, err
	}
	result := Result{Text: p.Text()}
	if repo != "" {
		result.Posture = p.status(repo)
	}
	return result, nil
}

// StatusLine returns a short line about the repository of the working directory for the status line, such as
// "orders-api: 2 urgent, 5 important open". It makes two requests, and a third when both counts are zero to check
// that the organisation monitors the repository. It stops after a few seconds. It
// returns "" outside a git repository.
func (s *Service) StatusLine(ctx context.Context) (string, error) {
	repo := s.deps.Repo()
	if repo == "" {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, statusLineTimeout)
	defer cancel()

	c, err := s.deps.Client(ctx)
	if err != nil {
		return "", err
	}
	p, err := readPosture(ctx, c, repo, 2)
	if err != nil {
		return "", err
	}

	return p.status(repo), nil
}

func (p Posture) status(repo string) string {
	name := output.Cell(repo[strings.LastIndex(repo, "/")+1:], 40)
	if !p.Monitored {
		return name + ": not monitored"
	}
	return fmt.Sprintf("%s: %d urgent, %d important open", name, p.Urgent, p.Important)
}
