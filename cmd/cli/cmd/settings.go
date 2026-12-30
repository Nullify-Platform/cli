package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/settings"
	"github.com/spf13/cobra"
)

var errInvalidAssignment = errors.New("invalid setting")

var settingsCmd = &cobra.Command{
	Use:   "settings",
	Short: "Read and change the settings of your organisation",
	Long: `Read and change the settings of your organisation.

The settings are in sections. 'nullify settings list' shows the sections, and
'nullify settings get <section>' shows the settings of one, with the values
that each one takes. A change keeps every setting that you do not name.`,
}

type settingsSection struct {
	Section     string `json:"section"`
	Description string `json:"description"`
}

var settingsListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the settings sections",
	Example: "  nullify settings list",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		sections := make([]settingsSection, len(settings.Sections))
		for i, s := range settings.Sections {
			sections[i] = settingsSection{Section: s.Name, Description: s.Short}
		}
		data, err := json.Marshal(sections)
		if err != nil {
			return err
		}
		return output.PrintTable(cmd, data, output.Table{Columns: []output.Column{
			{Header: "section", Fields: []string{"section"}},
			{Header: "description", Fields: []string{"description"}, Width: 80},
		}})
	},
}

var settingsTable = output.Table{Columns: []output.Column{
	{Header: "section", Fields: []string{"section"}},
	{Header: "setting", Fields: []string{"key"}, Width: 44},
	{Header: "value", Fields: []string{"value"}, Width: 40},
	{Header: "locked", Fields: []string{"locked"}},
	{Header: "description", Fields: []string{"help"}, Width: 100},
}}

var settingsGetCmd = &cobra.Command{
	Use:   "get [section] [setting]",
	Short: "Show every setting, one section or one setting",
	Example: `  nullify settings get
  nullify settings get pull-requests
  nullify settings get manager groundRules -o json`,
	Args:              cobra.MaximumNArgs(2),
	ValidArgsFunction: completeSettingsSection,
	RunE: func(cmd *cobra.Command, args []string) error {
		sections := settings.Sections
		if len(args) > 0 {
			section, err := settings.Lookup(args[0])
			if err != nil {
				return usageError("%w", err)
			}
			sections = []settings.Section{section}
		}
		authCtx, err := resolveCommandAuth(cmd.Context())
		if err != nil {
			return err
		}
		return showSettings(cmd, authCtx.APIClient(), sections, args)
	},
}

// showSettings prints the settings that it can read, and then fails when a section was not readable.
func showSettings(cmd *cobra.Command, c *api.Client, sections []settings.Section, args []string) error {
	rows := []settings.Setting{}
	var failures []error
	for _, section := range sections {
		snapshot, err := settings.Read(cmd.Context(), c, section)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if len(args) < 2 {
			rows = append(rows, snapshot.Settings...)
			continue
		}
		setting, err := snapshot.Get(args[1])
		if err != nil {
			return usageError("%w", err)
		}
		rows = append(rows, setting)
	}

	if len(rows) > 0 {
		data, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		if err := output.PrintTable(cmd, data, settingsTable); err != nil {
			return err
		}
	}
	if len(failures) > 0 {
		return networkError("%w", errors.Join(failures...))
	}
	return nil
}

var settingsSetCmd = &cobra.Command{
	Use:   "set <section> <setting>=<value>...",
	Short: "Change one or more settings of a section",
	Long: `Change one or more settings of a section and show each value before and after.

Write true or false for a switch, commas between the items of a list, and JSON
for a structured setting. An empty value clears a setting that can be empty. A
feature with an empty value goes back to the Nullify default. A value that
starts with @ is read from that file, and @- reads standard input. Write @@ for
a value that itself starts with @, such as a package scope.`,
	Example: `  nullify settings set pull-requests prReviewsEnabled=true pushScansEnabled=true
  nullify settings set manager automatedThreatInvestigations=true --dry-run
  nullify settings set program autonomy=announce_with_window announceWindowDays=3
  nullify settings set bughunt scope=@scope.json
  nullify settings set dependencies internalNamespaces=@@acme,go.acme.com/platform`,
	Args:              cobra.MinimumNArgs(2),
	ValidArgsFunction: completeSettingsSection,
	RunE: func(cmd *cobra.Command, args []string) error {
		assignments := make([]settings.Assignment, len(args)-1)
		for i, arg := range args[1:] {
			assignment, err := parseAssignment(cmd, arg)
			if err != nil {
				return usageError("%w", err)
			}
			assignments[i] = assignment
		}
		return setSettings(cmd, args[0], assignments)
	},
}

func parseAssignment(cmd *cobra.Command, arg string) (settings.Assignment, error) {
	key, value, ok := strings.Cut(arg, "=")
	if !ok || strings.TrimSpace(key) == "" {
		return settings.Assignment{}, fmt.Errorf("%w %q, expected <setting>=<value>", errInvalidAssignment, arg)
	}
	if strings.HasPrefix(value, "@@") {
		value = value[1:]
	} else if path, isFile := strings.CutPrefix(value, "@"); isFile {
		content, err := readTextFile(cmd, path)
		if err != nil {
			return settings.Assignment{}, err
		}
		value = content
	}
	return settings.Assignment{Key: key, Value: value}, nil
}

// readTextFile returns the text of a file, or of standard input for "-", without the last line break.
func readTextFile(cmd *cobra.Command, path string) (string, error) {
	var (
		content []byte
		err     error
	)
	if path == "-" {
		content, err = io.ReadAll(cmd.InOrStdin())
	} else {
		content, err = os.ReadFile(path)
	}
	if err != nil {
		return "", fmt.Errorf("read the value: %w", err)
	}
	return strings.TrimRight(string(content), "\r\n"), nil
}

func setSettings(cmd *cobra.Command, name string, assignments []settings.Assignment) error {
	section, err := settings.Lookup(name)
	if err != nil {
		return usageError("%w", err)
	}
	authCtx, err := resolveCommandAuth(cmd.Context())
	if err != nil {
		return err
	}
	return changeSettings(cmd, authCtx.APIClient(), section, assignments)
}

type settingsResult struct {
	Section  string             `json:"section"`
	Saved    bool               `json:"saved"`
	Changes  []settings.Change  `json:"changes"`
	Requests []settings.Request `json:"requests,omitempty"`
}

func changeSettings(cmd *cobra.Command, c *api.Client, section settings.Section, assignments []settings.Assignment) error {
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	ctx := cmd.Context()

	snapshot, err := settings.Read(ctx, c, section)
	if err != nil {
		return networkError("%w", err)
	}
	plan, err := snapshot.Plan(assignments)
	if err != nil {
		return usageError("%w", err)
	}

	result := settingsResult{Section: plan.Section, Changes: plan.Changes}
	if dryRun {
		if !plan.Secret {
			result.Requests = plan.Requests
		}
		return printSettingsResult(cmd, result, "Dry run, nothing was saved.")
	}
	if len(plan.Changes) == 0 {
		return printSettingsResult(cmd, result, "Nothing to change.")
	}

	if err := saveSettings(ctx, c, plan); err != nil {
		return err
	}
	result.Saved = true
	return printSettingsResult(cmd, result, "Saved.")
}

func saveSettings(ctx context.Context, c *api.Client, plan settings.Plan) error {
	if err := settings.Apply(ctx, c, plan); err != nil {
		return networkError("%w", err)
	}
	return nil
}

func printSettingsResult(cmd *cobra.Command, result settingsResult, status string) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return printView(cmd, data, func() (string, error) {
		lines := make([]string, 0, len(result.Changes)+1)
		for _, change := range result.Changes {
			lines = append(lines, fmt.Sprintf("%s: %s -> %s", output.Cell(change.Key, 0), settingText(change.Before), settingText(change.After)))
		}
		return strings.Join(append(lines, status), "\n"), nil
	})
}

func settingText(value any) string {
	if text := output.Cell(value, 120); text != "" {
		return text
	}
	return "(empty)"
}

func completeSettingsSection(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return settings.Names(), cobra.ShellCompDirectiveNoFileComp
}

func init() {
	addDryRunFlag(settingsSetCmd)
	settingsCmd.AddCommand(settingsListCmd, settingsGetCmd, settingsSetCmd)
	rootCmd.AddCommand(settingsCmd)
}
