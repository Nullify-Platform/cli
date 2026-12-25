package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var errNoAnswer = errors.New("no answer")

var actionAnswerCmd = &cobra.Command{
	Use:   "answer <id>",
	Short: "Answer an action item",
	Long: "Answer the question of an action item. 'nullify actions get <id>' shows the question and its options. " +
		"Give an option ID with --option, or use the flag that fits the question.",
	Example: `  nullify actions answer 01KACT... --option approve --reason "Agreed with the platform team"
  nullify actions answer 01KACT... --team 01KTEAM...
  nullify actions answer 01KACT... --text "The service was retired"`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		answer, err := actionAnswer(cmd.Flags())
		if err != nil {
			return usageError("%w", err)
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsAnswerActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdAnswer(ctx, api.CreateManagerActionItemsActionItemIdAnswerInput{ActionItemID: args[0], Answer: answer})
		}, actionDone[*models.EndpointsAnswerActionItemOutput]("Answered", args[0]))
	},
}

func actionAnswer(flags *pflag.FlagSet) (models.ActionitemanswerAnswer, error) {
	answer := models.ActionitemanswerAnswer{
		Text:         changedString(flags, "text"),
		Value:        changedString(flags, "value"),
		Other:        changedString(flags, "other"),
		TeamID:       changedString(flags, "team"),
		UserID:       changedString(flags, "user"),
		Reason:       changedString(flags, "reason"),
		DurationDays: changedInt(flags, "days"),
	}
	switch options := changedList(flags, "option"); len(options) {
	case 0:
	case 1:
		answer.OptionID = &options[0]
	default:
		answer.OptionIds = options
	}

	if multiple, _ := flags.GetBool("multiple"); multiple && answer.OptionID != nil {
		answer.OptionIds = []string{*answer.OptionID}
		answer.OptionID = nil
	}
	if answer.Text == nil && answer.Value == nil && answer.Other == nil && answer.TeamID == nil &&
		answer.UserID == nil && answer.OptionID == nil && answer.OptionIds == nil {
		return answer, fmt.Errorf("%w: use --option, --text, --value, --other, --team or --user", errNoAnswer)
	}
	return answer, nil
}

var actionDismissCmd = &cobra.Command{
	Use:   "dismiss <id>",
	Short: "Dismiss an action item",
	Long:  "Dismiss an action item. Nullify can ask again later, unless --decided is set.",
	Example: `  nullify actions dismiss 01KACT... --reason "Not this quarter"
  nullify actions dismiss 01KACT... --reason "The service was retired" --decided`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, _ := cmd.Flags().GetString("reason")
		in := api.CreateManagerActionItemsActionItemIdDismissInput{ActionItemID: args[0], Reason: reason, Disposition: new("not_now")}
		if decided, _ := cmd.Flags().GetBool("decided"); decided {
			in.Disposition = new("decided")
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsDismissActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdDismiss(ctx, in)
		}, actionDone[*models.EndpointsDismissActionItemOutput]("Dismissed", args[0]))
	},
}

var actionSnoozeCmd = &cobra.Command{
	Use:     "snooze <id>",
	Short:   "Hide an action item for some days",
	Example: `  nullify actions snooze 01KACT... --days 7 --reason "Release freeze"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		days, _ := cmd.Flags().GetInt("days")
		reason, _ := cmd.Flags().GetString("reason")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsSnoozeActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdSnooze(ctx, api.CreateManagerActionItemsActionItemIdSnoozeInput{ActionItemID: args[0], DurationDays: days, Reason: reason})
		}, actionDone[*models.EndpointsSnoozeActionItemOutput]("Snoozed", args[0]))
	},
}

var actionReopenCmd = &cobra.Command{
	Use:     "reopen <id>",
	Short:   "Open an action item again",
	Example: `  nullify actions reopen 01KACT... --reason "The service is back"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		reason, _ := cmd.Flags().GetString("reason")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsReopenActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdReopen(ctx, api.CreateManagerActionItemsActionItemIdReopenInput{ActionItemID: args[0], Reason: reason})
		}, actionDone[*models.EndpointsReopenActionItemOutput]("Reopened", args[0]))
	},
}

var actionAssignCmd = &cobra.Command{
	Use:     "assign <id>",
	Short:   "Give an action item to a team",
	Example: "  nullify actions assign 01KACT... --team 01KTEAM...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		team, _ := cmd.Flags().GetString("team")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsAssignTeamActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdAssignTeam(ctx, api.CreateManagerActionItemsActionItemIdAssignTeamInput{ActionItemID: args[0], TeamID: team})
		}, actionDone[*models.EndpointsAssignTeamActionItemOutput]("Assigned", args[0]))
	},
}

var actionAssignRepoCmd = &cobra.Command{
	Use:     "assign-repository <id>",
	Short:   "Make a team the owner of the repository of an action item",
	Example: "  nullify actions assign-repository 01KACT... --team 01KTEAM...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		team, _ := cmd.Flags().GetString("team")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsAssignRepoActionItemOutput, error) {
			return c.CreateManagerActionItemsActionItemIdAssignRepo(ctx, api.CreateManagerActionItemsActionItemIdAssignRepoInput{ActionItemID: args[0], TeamID: team})
		}, actionDone[*models.EndpointsAssignRepoActionItemOutput]("Assigned the repository of", args[0]))
	},
}

func actionDone[T any](verb, id string) func(T) string {
	return func(T) string { return fmt.Sprintf("%s action item %s.", verb, output.Cell(id, 0)) }
}

// addActionWriteCommands adds the commands that change an action item to the actions group.
func addActionWriteCommands(actions *cobra.Command) {
	answer := actionAnswerCmd.Flags()
	answer.StringSlice("option", nil, "Option ID. Repeat it for a question with more than one answer")
	answer.Bool("multiple", false, "The question takes more than one option, and you choose only one")
	answer.String("text", "", "Text answer")
	answer.String("value", "", "Date (YYYY-MM-DD), number or URL")
	answer.String("other", "", "Answer outside the listed options")
	answer.String("team", "", "Team ID")
	answer.String("user", "", "Chat user ID")
	answer.String("reason", "", "Reason for the answer")
	answer.Int("days", 0, "Days to accept the risk or to wait")

	actionDismissCmd.Flags().Bool("decided", false, "Do not ask again")
	actionSnoozeCmd.Flags().Int("days", 7, "Days to hide the item")
	for _, cmd := range []*cobra.Command{actionDismissCmd, actionSnoozeCmd, actionReopenCmd} {
		cmd.Flags().String("reason", "", "Reason")
		_ = cmd.MarkFlagRequired("reason")
	}
	for _, cmd := range []*cobra.Command{actionAssignCmd, actionAssignRepoCmd} {
		cmd.Flags().String("team", "", "Team ID")
		_ = cmd.MarkFlagRequired("team")
	}

	cmds := []*cobra.Command{actionAnswerCmd, actionDismissCmd, actionSnoozeCmd, actionReopenCmd, actionAssignCmd, actionAssignRepoCmd}
	addDryRunFlag(cmds...)
	actions.AddCommand(cmds...)
}
