package cmd

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/findings"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

const (
	sessionStartTimeout = 1400 * time.Millisecond
	maxContextPackBytes = 4096
)

var (
	sessionStartClientFactory = func(ctx context.Context) (*api.Client, error) {
		return getAPIClient(ctx)
	}
	sessionStartRepoDetector = detectRepoFullNameInDir
)

// newContextHookCmd builds the `session-start` hook subcommand that prints a
// fast, fail-open Nullify Context Pack for Claude Code and Codex sessions.
func newContextHookCmd() *cobra.Command {
	var (
		hookFormat string
		repoDir    string
		repoFlag   string
	)

	cmd := &cobra.Command{
		Use:   "session-start",
		Short: "Emit a compact Nullify Context Pack for AI coding sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := repoDir
			if dir == "" {
				dir, _ = os.Getwd()
			}
			var (
				pack string
				err  error
			)
			if repoFlag != "" {
				pack, err = runSessionStartHookForRepo(cmd.Context(), dir, repoFlag)
			} else {
				pack, err = runSessionStartHook(cmd.Context(), dir)
			}
			// SessionStart hooks always fail-open so a network issue never blocks an editor session.
			if err != nil || strings.TrimSpace(pack) == "" {
				return nil
			}
			return writeSessionStartOutput(cmd.OutOrStdout(), hookFormat, pack)
		},
	}

	cmd.Flags().StringVar(&hookFormat, "hook", "", "Hook envelope format (claude-code or codex)")
	cmd.Flags().StringVar(&repoDir, "dir", "", "Repository directory (defaults to current working directory)")
	cmd.Flags().StringVar(&repoFlag, "repo", "", "Repository owner/name override")
	return cmd
}

// attachContextHookCmd attaches the session-start context hook command to hooksCmd.
func attachContextHookCmd(parent *cobra.Command) {
	if parent == nil {
		return
	}
	parent.AddCommand(newContextHookCmd())
}

func writeSessionStartOutput(w interface{ Write([]byte) (int, error) }, hookFormat, pack string) error {
	switch strings.ToLower(strings.TrimSpace(hookFormat)) {
	case "claude-code", "codex":
		payload := struct {
			HookSpecificOutput struct {
				HookEventName     string `json:"hookEventName"`
				AdditionalContext string `json:"additionalContext"`
			} `json:"hookSpecificOutput"`
		}{}
		payload.HookSpecificOutput.HookEventName = "SessionStart"
		payload.HookSpecificOutput.AdditionalContext = pack
		b, err := json.Marshal(payload)
		if err != nil {
			return nil
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	default:
		_, err := fmt.Fprintln(w, pack)
		return err
	}
}

// runSessionStartHook builds a compact (<=4KB) markdown Nullify Context Pack
// within a strict <1.5s budget, failing open when unauthenticated or unreachable.
func runSessionStartHook(ctx context.Context, repoDir string) (string, error) {
	repo := sessionStartRepoDetector(ctx, repoDir)
	return runSessionStartHookForRepo(ctx, repoDir, repo)
}

func runSessionStartHookForRepo(ctx context.Context, repoDir, repo string) (string, error) {
	hookCtx, cancel := context.WithTimeout(ctx, sessionStartTimeout)
	defer cancel()

	c, err := sessionStartClientFactory(hookCtx)
	if err != nil || c == nil {
		return "", nil
	}
	return buildSessionStartContextPack(hookCtx, c, repo, repoDir), nil
}

func buildSessionStartContextPack(ctx context.Context, c *api.Client, repo, _ string) string {
	var (
		repoID       string
		repoSummary  string
		recipeBlock  string
		rulesBlock   string
		ownerBlock   string
		findingsList string
	)

	if repo != "" {
		repoID = lookupRepoIDFast(ctx, c, repo)
	}

	var wg sync.WaitGroup

	if repo != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := seccmd.RepositoryContext(ctx, c, repo)
			if err != nil || len(v.Data) == 0 {
				return
			}
			var summary struct {
				Branch   string `json:"defaultBranch"`
				Summary  string `json:"summary"`
				Projects []struct {
					Name      string   `json:"name"`
					Languages []string `json:"languages"`
				} `json:"projects"`
			}
			if json.Unmarshal(v.Data, &summary) != nil {
				return
			}
			var sb strings.Builder
			if summary.Summary != "" {
				sb.WriteString(output.Cell(summary.Summary, 420))
			}
			if len(summary.Projects) > 0 {
				var names []string
				for _, p := range summary.Projects[:min(len(summary.Projects), 4)] {
					if len(p.Languages) > 0 {
						names = append(names, fmt.Sprintf("%s (%s)", p.Name, strings.Join(p.Languages, "/")))
					} else {
						names = append(names, p.Name)
					}
				}
				if sb.Len() > 0 {
					sb.WriteByte('\n')
				}
				sb.WriteString("Projects: " + output.Cell(strings.Join(names, ", "), 220))
			}
			repoSummary = sb.String()
		}()
	}

	if repoID != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recipeBlock = fetchContextHookRecipe(ctx, c, repoID)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		var lines []string
		if grOut, grErr := c.ListManagerGroundrules(ctx, api.ListManagerGroundrulesInput{}); grErr == nil && grOut != nil {
			for _, rule := range formatHookGroundRules(grOut.GroundRules) {
				lines = append(lines, "- "+output.Cell(rule, 160))
			}
		}

		procedural := models.ModelsMemoryMemoryClassProcedural
		var anchors []string
		if repoID != "" {
			anchors = append(anchors, "repo:"+repoID)
		}
		if repo != "" && repo != repoID {
			anchors = append(anchors, "repo:"+repo)
		}
		out, err := c.CreateContextMemoriesSearch(ctx, api.CreateContextMemoriesSearchInput{
			Query:          "ways of working engineering ground rules conventions standards",
			MemoryClass:    &procedural,
			Anchors:        anchors,
			IncludeOrgWide: new(true),
			Limit:          new(5),
		})
		if err == nil && out != nil {
			for _, r := range out.Results[:min(len(out.Results), 5)] {
				content := ""
				if r.Memory.Content != nil {
					content = *r.Memory.Content
				}
				if content == "" {
					continue
				}
				lines = append(lines, "- "+output.Cell(content, 160))
			}
		}
		rulesBlock = strings.Join(lines, "\n")
	}()

	if repoID != "" || repo != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := cmp.Or(repoID, repo)
			data, err := doCmdAPIGet(ctx, c, "/admin/code-ownership", url.Values{"repositoryId": {target}})
			if err != nil {
				return
			}
			ownerBlock = formatHookCodeOwnership(data)
		}()
	}

	if repo != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var lines []string
			for _, sev := range []string{"critical", "high"} {
				res, err := findings.Search(ctx, c, findings.SearchOptions{
					Repository: repo,
					Severity:   sev,
					Limit:      3,
				})
				if err != nil {
					continue
				}
				for _, raw := range res.Findings {
					var f struct {
						Severity  string `json:"severity"`
						AiTitle   string `json:"aiTitle"`
						Title     string `json:"title"`
						FilePath  string `json:"filePath"`
						StartLine int    `json:"startLine"`
					}
					if json.Unmarshal(raw, &f) != nil {
						continue
					}
					title := cmp.Or(f.AiTitle, f.Title)
					loc := f.FilePath
					if f.StartLine > 0 && loc != "" {
						loc = fmt.Sprintf("%s:%d", loc, f.StartLine)
					}
					entry := fmt.Sprintf("- [%s] %s", strings.ToUpper(cmp.Or(f.Severity, sev)), output.Cell(title, 120))
					if loc != "" {
						entry += " (`" + output.Cell(loc, 80) + "`)"
					}
					lines = append(lines, entry)
					if len(lines) >= 5 {
						break
					}
				}
				if len(lines) >= 5 {
					break
				}
			}
			findingsList = strings.Join(lines, "\n")
		}()
	}

	wg.Wait()

	if repoSummary == "" && recipeBlock == "" && rulesBlock == "" && ownerBlock == "" && findingsList == "" {
		return ""
	}

	var b strings.Builder
	title := "## Nullify Context Pack"
	if repo != "" {
		title += " (" + output.Cell(repo, 120) + ")"
	}
	b.WriteString(title + "\n")

	if repoSummary != "" {
		b.WriteString("\n### Repository Summary\n" + repoSummary + "\n")
	}
	if recipeBlock != "" {
		b.WriteString("\n### Execution Recipe\n" + recipeBlock + "\n")
	}
	if ownerBlock != "" {
		b.WriteString("\n### Ownership & Routing\n" + ownerBlock + "\n")
	}
	if rulesBlock != "" {
		b.WriteString("\n### Standing Rules & Ways of Working\n" + rulesBlock + "\n")
	}
	if findingsList != "" {
		b.WriteString("\n### Open Critical/High Findings\n" + findingsList + "\n")
	}

	safe, _ := scanfile.Redact(strings.TrimSpace(b.String()))
	return truncateBytes(safe, maxContextPackBytes)
}

func lookupRepoIDFast(ctx context.Context, c *api.Client, repo string) string {
	owner, name, hasSlash := strings.Cut(repo, "/")
	search := repo
	if hasSlash && name != "" {
		search = name
	}
	out, err := c.ListAdminRepositories(ctx, api.ListAdminRepositoriesInput{
		Search: &search,
		Limit:  new(20),
	})
	if err != nil || out == nil {
		return ""
	}
	for _, r := range out.Repositories {
		if hasSlash && strings.EqualFold(r.Owner, owner) && strings.EqualFold(r.Repository, name) {
			return r.RepositoryID
		}
		if !hasSlash && strings.EqualFold(r.Repository, repo) {
			return r.RepositoryID
		}
	}
	return ""
}

func detectRepoFullNameInDir(ctx context.Context, dir string) string {
	if dir == "" {
		return lib.DetectRepoFullNameFromGit()
	}
	gitCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(gitCtx, "git", "-C", dir, "config", "--get", "remote.origin.url")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return parseGitRemoteOwnerRepo(strings.TrimSpace(string(out)))
}

func parseGitRemoteOwnerRepo(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimSuffix(raw, ".git")
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2] + "/" + parts[len(parts)-1]
		}
		return ""
	}
	if _, path, ok := strings.Cut(raw, ":"); ok {
		parts := strings.Split(strings.Trim(path, "/"), "/")
		if len(parts) >= 2 {
			return parts[len(parts)-2] + "/" + parts[len(parts)-1]
		}
	}
	return ""
}

func truncateBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "\n...[truncated]"
	limit := maxBytes - len(suffix)
	if limit <= 0 {
		return s[:maxBytes]
	}
	out := s[:limit]
	// Avoid splitting a multi-byte UTF-8 rune.
	for len(out) > 0 && (out[len(out)-1]&0xC0) == 0x80 {
		out = out[:len(out)-1]
	}
	if len(out) > 0 && (out[len(out)-1]&0x80) != 0 {
		out = out[:len(out)-1]
	}
	return out + suffix
}

type hookCodeOwnerEntry struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

func (e *hookCodeOwnerEntry) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		e.Name = strings.TrimSpace(s)
		return nil
	}
	type alias hookCodeOwnerEntry
	var raw alias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*e = hookCodeOwnerEntry(raw)
	return nil
}

func (e hookCodeOwnerEntry) label() string {
	name := strings.TrimSpace(e.Name)
	user := strings.TrimSpace(e.Username)
	email := strings.TrimSpace(e.Email)
	if name != "" && user != "" && !strings.EqualFold(name, user) {
		return fmt.Sprintf("%s (@%s)", name, strings.TrimPrefix(user, "@"))
	}
	if name != "" {
		return name
	}
	if user != "" {
		if strings.HasPrefix(user, "@") {
			return user
		}
		return "@" + user
	}
	return email
}

func formatHookCodeOwnership(data []byte) string {
	var own struct {
		Team          string               `json:"team"`
		Lead          *hookCodeOwnerEntry  `json:"lead"`
		SlackChannel  string               `json:"slackChannel"`
		TicketProject string               `json:"ticketProject"`
		Owners        []hookCodeOwnerEntry `json:"owners"`
		Reviewers     []hookCodeOwnerEntry `json:"reviewers"`
	}
	if json.Unmarshal(data, &own) != nil {
		return ""
	}
	var parts []string
	if own.Team != "" {
		parts = append(parts, "Team: "+output.Cell(own.Team, 60))
	}
	if own.Lead != nil {
		if lead := own.Lead.label(); lead != "" {
			parts = append(parts, "Lead: "+output.Cell(lead, 60))
		}
	}
	if own.SlackChannel != "" {
		parts = append(parts, "Slack: "+output.Cell(own.SlackChannel, 60))
	}
	if own.TicketProject != "" {
		parts = append(parts, "Tickets: "+output.Cell(own.TicketProject, 40))
	}
	if len(own.Owners) > 0 {
		var labels []string
		for _, o := range own.Owners {
			if l := o.label(); l != "" {
				labels = append(labels, l)
			}
		}
		if len(labels) > 0 {
			parts = append(parts, "CODEOWNERS: "+output.Cell(strings.Join(labels, ", "), 100))
		}
	}
	if len(own.Reviewers) > 0 {
		var labels []string
		for _, r := range own.Reviewers {
			if l := r.label(); l != "" {
				labels = append(labels, l)
			}
		}
		if len(labels) > 0 {
			parts = append(parts, "Reviewers: "+output.Cell(strings.Join(labels, ", "), 100))
		}
	}
	return strings.Join(parts, " · ")
}

func fetchContextHookRecipe(ctx context.Context, c *api.Client, repoID string) string {
	var buildCmd, testCmd, runCmd string

	if data, err := doCmdAPIGet(ctx, c, "/context/repositories/"+url.PathEscape(repoID)+"/execution-recipes", nil); err == nil {
		var resp struct {
			Recipes []struct {
				BuildCommand string `json:"buildCommand"`
				TestCommand  string `json:"testCommand"`
				RunCommand   string `json:"runCommand"`
			} `json:"recipes"`
		}
		if json.Unmarshal(data, &resp) == nil && len(resp.Recipes) > 0 {
			buildCmd = resp.Recipes[0].BuildCommand
			testCmd = resp.Recipes[0].TestCommand
			runCmd = resp.Recipes[0].RunCommand
		}
	}

	if buildCmd == "" && testCmd == "" && runCmd == "" {
		if repoOut, err := c.GetContextRepositoriesRepositoryId(ctx, api.GetContextRepositoriesRepositoryIdInput{
			RepositoryID: repoID,
		}); err == nil && repoOut != nil {
			for _, p := range repoOut.Repository.Projects {
				if p.ID == nil || strings.TrimSpace(*p.ID) == "" {
					continue
				}
				res, resErr := c.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipe(ctx, api.ListContextRepositoriesRepositoryIdProjectsProjectIdExecutionRecipeInput{
					RepositoryID: repoID,
					ProjectID:    strings.TrimSpace(*p.ID),
				})
				if resErr != nil || res == nil || res.Resolution.Recipe == nil {
					continue
				}
				for _, step := range res.Resolution.Recipe.Steps {
					cmd := strings.TrimSpace(step.Command)
					if cmd == "" {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(step.Phase)) {
					case "build", "compile":
						if buildCmd == "" {
							buildCmd = cmd
						}
					case "test", "verify", "check":
						if testCmd == "" {
							testCmd = cmd
						}
					case "run", "start", "serve":
						if runCmd == "" {
							runCmd = cmd
						}
					}
				}
				if buildCmd != "" || testCmd != "" || runCmd != "" {
					break
				}
			}
		}
	}

	var parts []string
	if buildCmd != "" {
		parts = append(parts, "build: `"+output.Cell(buildCmd, 120)+"`")
	}
	if testCmd != "" {
		parts = append(parts, "test: `"+output.Cell(testCmd, 120)+"`")
	}
	if runCmd != "" {
		parts = append(parts, "run: `"+output.Cell(runCmd, 120)+"`")
	}
	return strings.Join(parts, " | ")
}

func formatHookGroundRules(gr *models.ModelsManagerGroundRules) []string {
	if gr == nil {
		return nil
	}
	var out []string
	if gr.DisablePRCreation {
		out = append(out, "Automated PR creation is disabled")
	}
	if gr.DisablePRComments {
		out = append(out, "Automated PR comments are disabled")
	}
	if gr.DisablePRClosure {
		out = append(out, "Automated PR closure is disabled")
	}
	if gr.DisableTicketCreation {
		out = append(out, "Automated ticket creation is disabled")
	}
	if gr.DisableTicketComments {
		out = append(out, "Automated ticket comments are disabled")
	}
	if gr.DisableTicketClosure {
		out = append(out, "Automated ticket closure is disabled")
	}
	if gr.DisableChannelMessages {
		out = append(out, "Automated channel messages are disabled")
	}
	if gr.DisableDirectMessages {
		out = append(out, "Automated direct messages are disabled")
	}
	return out
}
