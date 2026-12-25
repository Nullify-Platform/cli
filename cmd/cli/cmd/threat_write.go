package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var threatCatalogTable = output.Table{Rows: "threats", Columns: []output.Column{
	{Header: "id", Fields: []string{"threat.id"}},
	{Header: "status", Fields: []string{"status"}},
	{Header: "severity", Fields: []string{"threat.severity"}},
	{Header: "title", Fields: []string{"threat.title", "threat.name"}, Width: 70},
	{Header: "investigation", Fields: []string{"investigationId"}},
}}

var threatCatalogCmd = &cobra.Command{
	Use:   "catalog",
	Short: "List the threats that Nullify tracks, and how each one affects you",
	Example: `  nullify threat catalog
  nullify threat catalog --verdict affected --severity critical
  nullify threat catalog --cve CVE-2021-44228`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		flags := cmd.Flags()
		in := api.ListManagerThreatsInput{
			Q: changedString(flags, "search"), CveID: changedString(flags, "cve"), Ecosystem: changedString(flags, "ecosystem"),
			Verdict: changedString(flags, "verdict"), Kind: changedString(flags, "kind"),
		}
		if severity, _ := flags.GetString("severity"); severity != "" {
			normalized, err := normalizeThreatSeverity(severity)
			if err != nil {
				return usageError("%w", err)
			}
			in.Severity = &normalized
		}
		page, _ := flags.GetInt("page")
		limit, _ := flags.GetInt("limit")
		in.Page, in.PageSize = &page, &limit
		return runRead(cmd, threatCatalogTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetThreatCatalogOutput, error) {
			return c.ListManagerThreats(ctx, in)
		})
	},
}

var threatInvestigateCmd = &cobra.Command{
	Use:   "investigate <threat-id>",
	Short: "Investigate how a threat in the catalog affects you",
	Example: `  nullify threat investigate 01KTHREAT...
  nullify threat investigate 01KTHREAT... --again`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		action := "investigate"
		if again, _ := cmd.Flags().GetBool("again"); again {
			action = "reinvestigate"
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPostThreatInvestigationOutput, error) {
			return c.CreateManagerThreatsThreatIdInvestigate(ctx, api.CreateManagerThreatsThreatIdInvestigateInput{ThreatID: args[0], Action: action})
		}, func(*models.EndpointsPostThreatInvestigationOutput) string {
			return fmt.Sprintf("Started the investigation of threat %s. See 'nullify threat list'.", output.Cell(args[0], 0))
		})
	},
}

// threatActionCmd is a command that sends one action to a threat investigation.
func threatActionCmd(use, action, short, done string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use + " <investigation-id>",
		Short:   short,
		Example: "  nullify threat " + use + " 01KINV...",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPatchThreatInvestigationOutput, error) {
				return c.PatchManagerThreatInvestigationsThreatInvestigationId(ctx, api.PatchManagerThreatInvestigationsThreatInvestigationIdInput{ThreatInvestigationID: args[0], Action: action})
			}, func(*models.EndpointsPatchThreatInvestigationOutput) string {
				return fmt.Sprintf("%s threat investigation %s.", done, output.Cell(args[0], 0))
			})
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

var threatRetryStages = []string{"impact", "report", "campaign", "rescans", "all"}

var threatRetryCmd = &cobra.Command{
	Use:     "retry <investigation-id>",
	Short:   "Run a stage of a threat investigation again",
	Example: "  nullify threat retry 01KINV... --stage impact",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		stage, _ := cmd.Flags().GetString("stage")
		if err := oneOf("stage", stage, threatRetryStages); err != nil {
			return err
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsRetryThreatInvestigationOutput, error) {
			return c.CreateManagerThreatInvestigationsThreatInvestigationIdRetry(ctx, api.CreateManagerThreatInvestigationsThreatInvestigationIdRetryInput{ThreatInvestigationID: args[0], Stage: stage})
		}, func(*models.EndpointsRetryThreatInvestigationOutput) string {
			return fmt.Sprintf("Started %s of threat investigation %s again.", stage, output.Cell(args[0], 0))
		})
	},
}

var threatProgressCmd = &cobra.Command{
	Use:     "progress <investigation-id>",
	Short:   "Show the stages of a threat investigation",
	Example: "  nullify threat progress 01KINV...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRead(cmd, output.Table{}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetThreatInvestigationProgressOutput, error) {
			return c.ListManagerThreatInvestigationsThreatInvestigationIdProgress(ctx, api.ListManagerThreatInvestigationsThreatInvestigationIdProgressInput{ThreatInvestigationID: args[0]})
		})
	},
}

// oneOf refuses a flag value that is not one of the choices.
func oneOf(flag, value string, choices []string) error {
	for _, choice := range choices {
		if value == choice {
			return nil
		}
	}
	return usageError("%w for --%s: %q, expected %s", errInvalidChoice, flag, value, strings.Join(choices, ", "))
}

func init() {
	threatCatalogCmd.Flags().String("search", "", "Text to search for")
	threatCatalogCmd.Flags().String("cve", "", "CVE ID")
	threatCatalogCmd.Flags().String("ecosystem", "", "Package ecosystem, for example npm")
	threatCatalogCmd.Flags().String("severity", "", "Severity (critical, high, medium, low or informational)")
	threatCatalogCmd.Flags().String("verdict", "", "How it affects you (affected or possibly_affected)")
	threatCatalogCmd.Flags().String("kind", "", "Kind (malware, vulnerability or campaign)")
	threatCatalogCmd.Flags().Int("page", 1, "Page number, starting at 1")
	threatCatalogCmd.Flags().Int("limit", 20, "Threats per page")

	threatInvestigateCmd.Flags().Bool("again", false, "Investigate a threat that was investigated before")
	threatRetryCmd.Flags().String("stage", "", "Stage ("+strings.Join(threatRetryStages, ", ")+")")
	_ = threatRetryCmd.MarkFlagRequired("stage")

	addDryRunFlag(threatInvestigateCmd, threatRetryCmd)
	threatCmd.AddCommand(
		threatCatalogCmd,
		threatInvestigateCmd,
		threatProgressCmd,
		threatRetryCmd,
		threatActionCmd("remediate", "activate", "Start the remediation campaign of a threat investigation", "Started the remediation campaign of"),
		threatActionCmd("reinvestigate", "reinvestigate", "Do a threat investigation again from the start", "Restarted"),
		threatActionCmd("refresh-research", "refresh_research", "Read the newest research about the threat", "Started new research for"),
		threatActionCmd("refresh-impact", "refresh_impact", "Check again which of your repositories are affected", "Started a new impact check for"),
		threatActionCmd("notify", "notify", "Send the messages of a threat investigation to your teams", "Sent the messages of"),
	)
}
