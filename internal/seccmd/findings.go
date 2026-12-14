package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/output"
)

const (
	findingsUsage = "/findings [--all] [--type T] [--severity S] [--status S] [--page N] [path]"
	// findingsPageSize is the number of findings that one page of /findings shows.
	findingsPageSize = 20
	// fileScopeLimit is the most findings of the repository that /findings reads to find those of a path.
	fileScopeLimit = 500
)

// Findings lists the findings of the repository of the working directory, one line each. With a path it lists the
// findings in that file or folder. With --all it lists the findings of the whole organisation. It shows open
// findings unless --status says otherwise.
func (s *Service) Findings(ctx context.Context, line string) (Result, error) {
	a, err := parseArgs(line, []string{"all"}, []string{"type", "severity", "status", "page"})
	if err != nil {
		return Result{}, fmt.Errorf("%w; %s", err, findingsUsage)
	}
	if len(a.positionals) > 1 {
		return Result{}, fmt.Errorf("%w: %s", ErrUsage, findingsUsage)
	}
	page, err := a.positiveInt("page", 1)
	if err != nil {
		return Result{}, err
	}

	if page > math.MaxInt32/findingsPageSize {
		return Result{}, fmt.Errorf("%w: --page is too large", ErrUsage)
	}
	opts := findings.SearchOptions{Severity: a.flags["severity"], Status: a.flags["status"]}
	if opts.Status == "" {
		opts.Status = "open"
	}
	if t := a.flags["type"]; t != "" {
		if opts.APITypes, err = findings.APITypesFor(t); err != nil {
			return Result{}, err
		}
	}

	var notes []string
	scope := "this organisation"
	repo := ""
	if a.flags["all"] == "" && findings.HasRepository(opts.APITypes) {
		repo = s.deps.Repo()
		if repo == "" {
			notes = append(notes, "No git remote here, so this lists the whole organisation.")
		}
	}
	if repo != "" {
		opts.Repository = repo
		scope = output.Cell(repo, 0)
	}

	filter := ""
	if len(a.positionals) == 1 {
		filter = s.repoPath(ctx, a.positionals[0])
		opts.Limit = fileScopeLimit
		scope = fmt.Sprintf("%s in %s", scope, output.Cell(filter, 0))
	}

	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	var result findings.SearchResult
	if filter == "" {
		result, err = findings.SearchPage(ctx, c, opts, page, findingsPageSize)
	} else {
		result, err = findings.Search(ctx, c, opts)
	}
	if err != nil {
		return Result{}, err
	}

	if result.Total == 0 && repo != "" {
		_, monitored, err := monitoredRepository(ctx, c, repo)
		if err != nil {
			return Result{}, fmt.Errorf("check whether %s is monitored: %w", output.Cell(repo, 0), err)
		}
		if !monitored {
			return Result{Text: notMonitored(output.Cell(repo, 0), "Run /findings --all to list the findings of the whole organisation.")}, nil
		}
	}

	rows, err := decodeRows(result.Findings)
	if err != nil {
		return Result{}, err
	}
	total := result.Total
	if filter != "" {
		rows = inPath(rows, filter)
		total = len(rows)
		rows = rows[min(len(rows), (page-1)*findingsPageSize):]
		if result.Truncated {
			notes = append(notes, fmt.Sprintf("Only the first %d of %d findings were checked for this path.", result.Returned, result.Total))
		}
	}

	return Result{Text: findingsPage(rows, total, page, scope, opts.Status, notes)}, nil
}

// repoPath returns p relative to the root of the git repository, as findings name their files. p is relative to the
// working directory. Outside a git repository it returns p as it is.
func (s *Service) repoPath(ctx context.Context, p string) string {
	p = filepath.ToSlash(p)
	prefix, err := git(ctx, s.deps.Dir, "", "rev-parse", "--show-prefix")
	if err != nil {
		return path.Clean(p)
	}
	return path.Clean(path.Join(strings.TrimSpace(prefix), p))
}

func decodeRows(raw []json.RawMessage) ([]finding, error) {
	rows := make([]finding, 0, len(raw))
	for _, r := range raw {
		var f finding
		if err := json.Unmarshal(r, &f); err != nil {
			return nil, fmt.Errorf("%w: finding: %w", ErrUnreadableResponse, err)
		}
		rows = append(rows, f)
	}
	return rows, nil
}

// inPath returns the findings in the file p or in the folder p.
func inPath(rows []finding, p string) []finding {
	var out []finding
	for _, f := range rows {
		for _, file := range []string{f.FilePath, f.PackageFilePath} {
			if file != "" && (p == "." || file == p || strings.HasPrefix(file, p+"/")) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// findingsPage formats page page of rows: a heading, one line a finding, and how to see the next page.
func findingsPage(rows []finding, total, page int, scope, status string, notes []string) string {
	var b strings.Builder
	for _, n := range notes {
		fmt.Fprintln(&b, n)
	}

	first := (page - 1) * findingsPageSize
	if len(rows) == 0 {
		fmt.Fprintf(&b, "No %s findings for %s", status, scope)
		if page > 1 {
			fmt.Fprintf(&b, " on page %d", page)
		}
		b.WriteString(".")
		return b.String()
	}

	shown := rows[:min(len(rows), findingsPageSize)]
	fmt.Fprintf(&b, "%d %s findings for %s (%d to %d):\n", total, status, scope, first+1, first+len(shown))
	for _, f := range shown {
		fmt.Fprintln(&b, f.line())
	}
	if more := total - first - len(shown); more > 0 {
		fmt.Fprintf(&b, "%d more. Add --page %d to see the next page.\n", more, page+1)
	}
	b.WriteString("Run /triage <id> for the report of a finding.")
	return b.String()
}
