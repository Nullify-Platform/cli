package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/settings"
	"github.com/spf13/cobra"
)

var (
	errTeamNotFound     = errors.New("team not found")
	errRuleNotFound     = errors.New("rule not found")
	errWorkflowNotFound = errors.New("workflow not found")
	errOneTextSource    = errors.New("give the text as an argument or with --file, not both")
)

const waysOfWorkingSetting = "groundRules"

var waysOfWorkingCmd = &cobra.Command{
	Use:   "ways-of-working",
	Short: "Tell Nullify how your organisation and teams work",
	Long: `Tell Nullify, in your own words, how your organisation and teams work: who to
contact, how to open pull requests and tickets, and what to leave alone. A team
can have rules of its own. Nullify can also build workflows from the text.`,
}

var waysShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show the ways of working of your organisation or of one team",
	Example: `  nullify ways-of-working show
  nullify ways-of-working show --team 01KTEAM...`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if teamID, _ := cmd.Flags().GetString("team"); teamID != "" {
			return runRead(cmd, teamRulesTable, func(ctx context.Context, c *api.Client) (teamRules, error) {
				return readTeamRules(ctx, c, teamID)
			})
		}

		section, err := settings.Lookup("manager")
		if err != nil {
			return err
		}
		authCtx, err := resolveCommandAuth(cmd.Context())
		if err != nil {
			return err
		}
		return showWaysOfWorking(cmd, authCtx.APIClient(), section)
	},
}

func showWaysOfWorking(cmd *cobra.Command, c *api.Client, section settings.Section) error {
	snapshot, err := settings.Read(cmd.Context(), c, section)
	if err != nil {
		return networkError("%w", err)
	}
	setting, err := snapshot.Get(waysOfWorkingSetting)
	if err != nil {
		return err
	}
	text, _ := setting.Value.(string)
	data, err := json.Marshal(map[string]string{"waysOfWorking": text})
	if err != nil {
		return err
	}
	return printView(cmd, data, func() (string, error) {
		if text == "" {
			return "No ways of working are set.", nil
		}
		return (&terminalError{err: errors.New(text)}).Error(), nil
	})
}

var waysSetCmd = &cobra.Command{
	Use:   "set [text]",
	Short: "Replace the ways of working of your organisation",
	Example: `  nullify ways-of-working set "Open one pull request for each service. Ask the platform team first."
  nullify ways-of-working set --file ways-of-working.md --dry-run
  cat ways-of-working.md | nullify ways-of-working set --file -`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path, _ := cmd.Flags().GetString("file")
		if (len(args) == 1) == (path != "") {
			return usageError("%w", errOneTextSource)
		}
		text := strings.Join(args, "")
		if path != "" {
			content, err := readTextFile(cmd, path)
			if err != nil {
				return usageError("%w", err)
			}
			text = content
		}
		return setSettings(cmd, "manager", []settings.Assignment{{Key: waysOfWorkingSetting, Value: text}})
	},
}

type teamRules struct {
	TeamID string                    `json:"teamId"`
	Team   string                    `json:"team"`
	Rules  []models.ModelsGroundRule `json:"rules"`
}

var teamRulesTable = output.Table{Rows: "rules", Columns: []output.Column{
	{Header: "id", Fields: []string{"id"}},
	{Header: "title", Fields: []string{"title"}, Width: 50},
	{Header: "description", Fields: []string{"description"}, Width: 100},
}}

func readTeamRules(ctx context.Context, c *api.Client, teamID string) (teamRules, error) {
	out, err := c.ListAdminTeams(ctx, api.ListAdminTeamsInput{Ids: []string{teamID}, SkipUserEnrichment: new(true)})
	if err != nil {
		return teamRules{}, err
	}
	i := slices.IndexFunc(out.Teams, func(t models.ModelsTeam) bool { return t.ID == teamID })
	if i < 0 {
		return teamRules{}, usageError("%w: %s", errTeamNotFound, teamID)
	}
	return teamRules{TeamID: teamID, Team: out.Teams[i].Name, Rules: slices.Clone(out.Teams[i].GroundRules)}, nil
}

func saveTeamRules(ctx context.Context, c *api.Client, rules teamRules) (teamRules, error) {
	payload := append([]models.ModelsGroundRule{}, rules.Rules...)
	updated, err := c.PutTeamGroundRules(ctx, rules.TeamID, payload)
	if err == nil {
		rules.Rules = updated
		return rules, nil
	}
	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) || (apiErr.StatusCode != http.StatusNotFound && apiErr.StatusCode != http.StatusMethodNotAllowed) {
		return teamRules{}, err
	}
	in := api.PatchAdminTeamsTeamIDInput{TeamID: rules.TeamID, GroundRules: payload}
	out, err := c.PatchAdminTeamsTeamID(ctx, in)
	if err != nil {
		return teamRules{}, err
	}
	rules.Rules = out.Team.GroundRules
	return rules, nil
}

var waysAddCmd = &cobra.Command{
	Use:     "add",
	Short:   "Add a rule to the ways of working of a team",
	Example: `  nullify ways-of-working add --team 01KTEAM... --title "Reviews" --description "Two approvals on payments code"`,
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		teamID, _ := cmd.Flags().GetString("team")
		title, _ := cmd.Flags().GetString("title")
		description, _ := cmd.Flags().GetString("description")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (teamRules, error) {
			rules, err := readTeamRules(ctx, c, teamID)
			if err != nil {
				return rules, err
			}
			rules.Rules = append(rules.Rules, models.ModelsGroundRule{Title: title, Description: description})
			return saveTeamRules(ctx, c, rules)
		}, savedTeamRules)
	},
}

var waysRemoveCmd = &cobra.Command{
	Use:     "remove <rule-id>",
	Short:   "Remove a rule from the ways of working of a team",
	Example: "  nullify ways-of-working remove 01KRULE... --team 01KTEAM...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		teamID, _ := cmd.Flags().GetString("team")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (teamRules, error) {
			rules, err := readTeamRules(ctx, c, teamID)
			if err != nil {
				return rules, err
			}
			before := len(rules.Rules)
			rules.Rules = slices.DeleteFunc(rules.Rules, func(r models.ModelsGroundRule) bool { return r.ID == args[0] })
			if len(rules.Rules) == before {
				return rules, usageError("%w: team %s has no rule %s", errRuleNotFound, teamID, args[0])
			}
			return saveTeamRules(ctx, c, rules)
		}, savedTeamRules)
	},
}

func savedTeamRules(rules teamRules) string {
	return fmt.Sprintf("Saved. %s has %d rules.", output.Cell(rules.Team, 0), len(rules.Rules))
}

var workflowsTable = output.Table{Rows: "workflows", Columns: []output.Column{
	{Header: "id", Fields: []string{"id"}},
	{Header: "status", Fields: []string{"effectiveStatus"}},
	{Header: "team", Fields: []string{"teamName", "scope"}},
	{Header: "workflow", Fields: []string{"interpretation", "sourceExcerpt"}, Width: 100},
}, Summary: func(doc map[string]any) string {
	if doc["enabled"] == true {
		return ""
	}
	return "Workflows are off. To turn them on: nullify settings set features ways_of_working_workflows=true"
}}

var waysWorkflowsCmd = &cobra.Command{
	Use:     "workflows",
	Short:   "List the workflows that Nullify built from your ways of working",
	Example: "  nullify ways-of-working workflows",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, workflowsTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetManagerWorkflowsOutput, error) {
			return c.ListManagerWorkflows(ctx, api.ListManagerWorkflowsInput{})
		})
	},
}

func workflowStateCmd(use, short, done string, disabled bool) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use + " <workflow-id>",
		Short:   short,
		Example: "  nullify ways-of-working " + use + " 01KFLOW...",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPatchManagerWorkflowOutput, error) {
				return setWorkflowState(ctx, c, args[0], disabled)
			}, func(*models.EndpointsPatchManagerWorkflowOutput) string {
				return fmt.Sprintf("%s workflow %s.", done, output.Cell(args[0], 0))
			})
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

func setWorkflowState(ctx context.Context, c *api.Client, id string, disabled bool) (*models.EndpointsPatchManagerWorkflowOutput, error) {
	out, err := c.ListManagerWorkflows(ctx, api.ListManagerWorkflowsInput{})
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(out.Workflows, func(w models.ModelsManagerWorkflow) bool { return w.ID == id })
	if i < 0 {
		return nil, usageError("%w: %s", errWorkflowNotFound, id)
	}
	return c.PatchManagerWorkflowsWorkflowId(ctx, api.PatchManagerWorkflowsWorkflowIdInput{
		WorkflowID: id, Disabled: &disabled, ExpectedUpdatedAt: &out.Workflows[i].UpdatedAt,
	})
}

func init() {
	waysShowCmd.Flags().String("team", "", "Team ID")
	waysSetCmd.Flags().String("file", "", "File that holds the text (- for standard input)")
	waysAddCmd.Flags().String("team", "", "Team ID")
	waysAddCmd.Flags().String("title", "", "Title of the rule")
	waysAddCmd.Flags().String("description", "", "What the rule says")
	waysRemoveCmd.Flags().String("team", "", "Team ID")
	_ = waysAddCmd.MarkFlagRequired("team")
	_ = waysAddCmd.MarkFlagRequired("title")
	_ = waysRemoveCmd.MarkFlagRequired("team")

	addDryRunFlag(waysSetCmd, waysAddCmd, waysRemoveCmd)
	waysOfWorkingCmd.AddCommand(
		waysShowCmd,
		waysSetCmd,
		waysAddCmd,
		waysRemoveCmd,
		waysWorkflowsCmd,
		workflowStateCmd("enable-workflow", "Turn a workflow on again", "Enabled", false),
		workflowStateCmd("disable-workflow", "Turn a workflow off", "Disabled", true),
	)
	rootCmd.AddCommand(waysOfWorkingCmd)
}
