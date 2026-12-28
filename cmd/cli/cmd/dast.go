package cmd

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/pentest"
	"github.com/nullify-platform/cli/internal/settings"
	"github.com/spf13/cobra"
)

var scansTable = output.Table{Rows: "scans", Columns: []output.Column{
	{Header: "id", Fields: []string{"id"}},
	{Header: "status", Fields: []string{"status"}},
	{Header: "application", Fields: []string{"appName", "appId"}, Width: 40},
	{Header: "progress", Fields: []string{"progress"}},
	{Header: "started", Fields: []string{"startTime", "startedAt", "createdAt"}},
	{Header: "ended", Fields: []string{"endTime", "endedAt"}},
	{Header: "failure", Fields: []string{"failureReason"}, Width: 60},
}}

type bughuntStatus struct {
	Enabled          bool   `json:"enabled"`
	Cadence          string `json:"cadence"`
	Intensity        string `json:"intensity"`
	RulesAcceptedAt  string `json:"rulesOfEngagementAcceptedAt,omitempty"`
	Ownership        string `json:"ownership"`
	LastDecisionAt   string `json:"lastDecisionAt,omitempty"`
	LastDecisionRan  bool   `json:"lastDecisionRan"`
	SkipReason       string `json:"skipReason,omitempty"`
	LatestScanStatus string `json:"latestScanStatus,omitempty"`
}

var bughuntStatusTable = output.Table{Record: []output.Column{
	{Header: "Scheduled hunts on", Fields: []string{"enabled"}},
	{Header: "How often", Fields: []string{"cadence"}},
	{Header: "Intensity", Fields: []string{"intensity"}},
	{Header: "Rules accepted", Fields: []string{"rulesOfEngagementAcceptedAt"}},
	{Header: "Asset ownership", Fields: []string{"ownership"}},
	{Header: "Last schedule check", Fields: []string{"lastDecisionAt"}},
	{Header: "Hunt started then", Fields: []string{"lastDecisionRan"}},
	{Header: "Reason for no hunt", Fields: []string{"skipReason"}, Width: 100},
	{Header: "Latest hunt", Fields: []string{"latestScanStatus"}, Width: 100},
}}

var bughuntStatusCmd = &cobra.Command{
	Use:     "status",
	Short:   "Show the schedule, the last hunts and why a hunt did not start",
	Example: "  nullify bughunt status",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, bughuntStatusTable, readBughuntStatus)
	},
}

func readBughuntStatus(ctx context.Context, c *api.Client) (bughuntStatus, error) {
	config, err := c.ListDastBughuntConfig(ctx, api.ListDastBughuntConfigInput{})
	if err != nil {
		return bughuntStatus{}, err
	}
	scans, err := c.ListDastBughuntScans(ctx, api.ListDastBughuntScansInput{Limit: new(5)})
	if err != nil {
		return bughuntStatus{}, err
	}

	status := bughuntStatus{
		Enabled:         config.Config.Enabled,
		Intensity:       string(config.Config.Intensity),
		RulesAcceptedAt: value(config.Config.RoeAcknowledgedAt),
		Ownership:       string(value(config.OwnershipVerification.Status)),
	}
	if config.Config.Cadence != nil {
		status.Cadence = string(*config.Config.Cadence)
	}
	if decision := config.Config.ScheduleDecision; decision != nil {
		status.LastDecisionAt = decision.DecidedAt
		status.LastDecisionRan = decision.Proceed
		status.SkipReason = value(decision.SkipReason)
	}
	if len(scans.Scans) > 0 {
		latest := scans.Scans[0]
		status.LatestScanStatus = strings.TrimSpace(fmt.Sprintf("%s %s %s", latest.ID, latest.Status, value(latest.FailureReason)))
	}
	return status, nil
}

func bughuntSwitchCmd(use, short, enabled string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     use,
		Short:   short,
		Example: "  nullify bughunt " + use,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return setSettings(cmd, "bughunt", []settings.Assignment{{Key: "enabled", Value: enabled}})
		},
	}
	addDryRunFlag(cmd)
	return cmd
}

var bughuntIntensities = []string{"low", "medium", "high"}

var bughuntRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Start a bug hunt now",
	Long:  "Start a bug hunt now with the saved scope and rules. With --suite, run one test suite only.",
	Example: `  nullify bughunt run
  nullify bughunt run --suite port_scan --intensity low`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		suite, _ := cmd.Flags().GetString("suite")
		var intensity *models.ModelsBugHuntScanIntensity
		if chosen := changedString(cmd.Flags(), "intensity"); chosen != nil {
			if err := oneOf("intensity", *chosen, bughuntIntensities); err != nil {
				return err
			}
			intensity = new(models.ModelsBugHuntScanIntensity(*chosen))
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (startedScan, error) {
			return startBughunt(ctx, c, suite, intensity)
		}, func(out startedScan) string { return "Started bug hunt " + output.Cell(out.ScanID, 0) + "." })
	},
}

type startedScan struct {
	ScanID string `json:"scanId"`
}

func startBughunt(ctx context.Context, c *api.Client, suite string, intensity *models.ModelsBugHuntScanIntensity) (startedScan, error) {
	if suite == "" {
		out, err := c.CreateDastBughuntScans(ctx, api.CreateDastBughuntScansInput{Intensity: intensity})
		if err != nil {
			return startedScan{}, err
		}
		return startedScan{ScanID: out.ScanID}, nil
	}
	out, err := c.CreateDastBughuntSuitesSuiteRunNow(ctx, api.CreateDastBughuntSuitesSuiteRunNowInput{Suite: suite, Intensity: intensity})
	if err != nil {
		return startedScan{}, err
	}
	return startedScan{ScanID: out.ScanID}, nil
}

var bughuntScansCmd = &cobra.Command{
	Use:     "scans",
	Short:   "List the bug hunts",
	Example: "  nullify bughunt scans --limit 5",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		limit, _ := cmd.Flags().GetInt("limit")
		return runRead(cmd, scansTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetBugHuntScansOutput, error) {
			return c.ListDastBughuntScans(ctx, api.ListDastBughuntScansInput{Limit: &limit})
		})
	},
}

var bughuntStopCmd = &cobra.Command{
	Use:     "stop <scan-id>",
	Short:   "Stop a bug hunt",
	Example: "  nullify bughunt stop 01KSCAN...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsStopBugHuntScanOutput, error) {
			return c.CreateDastBughuntScansScanIdStop(ctx, api.CreateDastBughuntScansScanIdStopInput{ScanID: args[0]})
		}, func(*models.EndpointsStopBugHuntScanOutput) string {
			return "Stopped bug hunt " + output.Cell(args[0], 0) + "."
		})
	},
}

var pentestApplicationsCmd = &cobra.Command{
	Use:     "applications",
	Short:   "List the applications that you can pentest",
	Example: "  nullify pentest applications",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runRead(cmd, output.Table{Rows: "applications", Columns: []output.Column{
			{Header: "id", Fields: []string{"id"}},
			{Header: "name", Fields: []string{"name"}, Width: 60},
			{Header: "description", Fields: []string{"description"}, Width: 80},
		}}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetDASTApplicationsOutput, error) {
			return c.ListDastApplications(ctx, api.ListDastApplicationsInput{Limit: new(100)})
		})
	},
}

var pentestScansCmd = &cobra.Command{
	Use:     "scans",
	Short:   "List the pentests",
	Example: "  nullify pentest scans --limit 5",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		limit, _ := cmd.Flags().GetInt("limit")
		return runRead(cmd, scansTable, func(ctx context.Context, c *api.Client) (*models.EndpointsGetPentestScansOutput, error) {
			return c.ListDastPentestScans(ctx, api.ListDastPentestScansInput{Limit: &limit})
		})
	},
}

var pentestStopCmd = &cobra.Command{
	Use:     "stop <scan-id>",
	Short:   "Stop a pentest",
	Example: "  nullify pentest stop 01KSCAN...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsStopPentestScanOutput, error) {
			return c.CreateDastPentestScansScanIdStop(ctx, api.CreateDastPentestScansScanIdStopInput{ScanID: args[0]})
		}, func(*models.EndpointsStopPentestScanOutput) string {
			return "Stopped pentest " + output.Cell(args[0], 0) + "."
		})
	},
}

var pentestScheduleCmd = &cobra.Command{
	Use:   "schedule",
	Short: "Run the pentest of an application on a schedule",
	Long:  "Run the pentest of an application on a schedule. The target must be confirmed as non-production. On a self-hosted installation, a schedule that an administrator saves starts on its own. Nullify approves other schedules before their first run.",
}

var pentestScheduleShowCmd = &cobra.Command{
	Use:     "show <application-id>",
	Short:   "Show the pentest schedule of an application",
	Example: "  nullify pentest schedule show 01KAPP...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRead(cmd, output.Table{Object: "schedule", Record: []output.Column{
			{Header: "Schedule", Fields: []string{"id"}},
			{Header: "Status", Fields: []string{"status"}},
			{Header: "How often", Fields: []string{"cadence"}},
			{Header: "Next run", Fields: []string{"nextDueAt"}},
			{Header: "Stages", Fields: []string{"stages"}},
			{Header: "Approved until", Fields: []string{"expiresAt"}},
		}}, func(ctx context.Context, c *api.Client) (*models.EndpointsGetPentestScheduleOutput, error) {
			return c.ListDastPentestApplicationsApplicationIdSchedule(ctx, api.ListDastPentestApplicationsApplicationIdScheduleInput{ApplicationID: args[0]})
		})
	},
}

var pentestCadences = []string{"daily", "weekly", "fortnightly", "monthly"}

var pentestScheduleSetCmd = &cobra.Command{
	Use:   "set <application-id>",
	Short: "Save the pentest schedule of an application",
	Long: "Save the pentest schedule of an application, in place of the one it has. When the application has more than one " +
		"deployment, name the one to test with --target-host.",
	Example: "  nullify pentest schedule set 01KAPP... --cadence weekly --first-run 2027-01-04T02:00:00Z --credential 01KCRED...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		req, err := scheduleRequest(cmd, args[0])
		if err != nil {
			return err
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (*models.EndpointsPutPentestScheduleOutput, error) {
			return pentest.SaveSchedule(ctx, c, req, time.Now())
		}, func(out *models.EndpointsPutPentestScheduleOutput) string {
			return fmt.Sprintf("Saved schedule %s. Its status is %s.", output.Cell(out.Schedule.ID, 0), output.Cell(string(out.Schedule.Status), 0))
		})
	},
}

func scheduleRequest(cmd *cobra.Command, applicationID string) (pentest.ScheduleRequest, error) {
	flags := cmd.Flags()
	cadence, _ := flags.GetString("cadence")
	if err := oneOf("cadence", cadence, pentestCadences); err != nil {
		return pentest.ScheduleRequest{}, err
	}
	stages, err := changedChoices(flags, "stage", pentest.Stages)
	if err != nil {
		return pentest.ScheduleRequest{}, usageError("%w", err)
	}
	first, err := changedDate(flags, "first-run", 0)
	if err != nil {
		return pentest.ScheduleRequest{}, usageError("%w", err)
	}
	firstRun, err := time.Parse(time.RFC3339, value(first))
	if err != nil {
		return pentest.ScheduleRequest{}, usageError("%w for --first-run: %w", errInvalidDate, err)
	}
	targetHost, _ := flags.GetString("target-host")
	return pentest.ScheduleRequest{
		AssessmentRequest: pentest.AssessmentRequest{AppID: applicationID, TargetHost: targetHost},
		Cadence:           cadence,
		FirstRun:          firstRun,
		CredentialIDs:     changedList(flags, "credential"),
		Stages:            stages,
	}, nil
}

var pentestScheduleRemoveCmd = &cobra.Command{
	Use:     "remove <application-id>",
	Short:   "End the pentest schedule of an application",
	Example: "  nullify pentest schedule remove 01KAPP...",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (deletedView, error) {
			_, err := c.DeleteDastPentestApplicationsApplicationIdSchedule(ctx, api.DeleteDastPentestApplicationsApplicationIdScheduleInput{ApplicationID: args[0]})
			return deletedView{ID: args[0], Deleted: true}, err
		}, func(out deletedView) string {
			return "Ended the pentest schedule of application " + output.Cell(out.ID, 0) + "."
		})
	},
}

func init() {
	bughuntRunCmd.Flags().String("suite", "", "Test suite to run, as 'nullify settings get bughunt suites -o json' names it")
	bughuntRunCmd.Flags().String("intensity", "", "Intensity ("+strings.Join(bughuntIntensities, ", ")+"; default: the saved intensity)")
	bughuntScansCmd.Flags().Int("limit", 20, "Most bug hunts to list")
	pentestScansCmd.Flags().Int("limit", 20, "Most pentests to list")

	set := pentestScheduleSetCmd.Flags()
	set.String("cadence", "", "How often ("+strings.Join(pentestCadences, ", ")+")")
	set.String("first-run", "", "Time of the first run, as RFC 3339 or YYYY-MM-DD (midnight UTC)")
	set.StringSlice("credential", nil, "Credential IDs that the pentest signs in with")
	set.StringSlice("stage", nil, "Stages to run: "+strings.Join(pentest.Stages, ", ")+" (default all)")
	set.String("target-host", "", "The URL of the deployment to test, needed when the application has more than one")
	for _, name := range []string{"cadence", "first-run", "credential"} {
		_ = pentestScheduleSetCmd.MarkFlagRequired(name)
	}

	addDryRunFlag(bughuntRunCmd, bughuntStopCmd, pentestStopCmd, pentestScheduleSetCmd, pentestScheduleRemoveCmd)
	bughuntCmd.AddCommand(
		bughuntStatusCmd,
		bughuntSwitchCmd("enable", "Turn scheduled bug hunts on", "true"),
		bughuntSwitchCmd("disable", "Turn scheduled bug hunts off", "false"),
		bughuntRunCmd,
		bughuntScansCmd,
		bughuntStopCmd,
	)
	pentestScheduleCmd.AddCommand(pentestScheduleShowCmd, pentestScheduleSetCmd, pentestScheduleRemoveCmd)
	pentestCmd.AddCommand(pentestApplicationsCmd, pentestScansCmd, pentestStopCmd, pentestScheduleCmd)
}
