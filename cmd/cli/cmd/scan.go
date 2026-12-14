package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Start cloud scans and inspect scan runs",
	Long:  "Start a cloud scan, check the status of a running scan, and list historical scan runs per scanner type.",
}

func noScanArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return usageError("%s takes no arguments. Use scan start for a cloud scan or scan runs --type <scanner> for history", cmd.CommandPath())
	}
	return nil
}

var scanStartCmd = &cobra.Command{
	Use:     "start",
	Args:    noScanArgs,
	Short:   "Start a cloud scan",
	Example: "  nullify scan start",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return err
		}
		apiClient := authCtx.APIClient()

		result, err := apiClient.CreateContextCloudScanStart(ctx, api.CreateContextCloudScanStartInput{})
		if err != nil {
			return err
		}

		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return output.Print(cmd, data)
	},
}

var scanStatusCmd = &cobra.Command{
	Use:   "status <scanId>",
	Short: "Get the status of a cloud scan",
	Args:  cobra.ExactArgs(1),
	Long: "Get the status of a cloud scan by the scan ID that 'nullify scan start' prints. " +
		"Until a cloud provider reports on the scan, the status is in_progress with no providers. " +
		"The server gives the same answer for a scan ID that does not exist.",
	Example: "  nullify scan status 01J9Z8X7W6V5T4S3R2Q1P0N9M8",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		if !isNullifyID(args[0]) {
			return usageError("%w %q: expected the 26-character scan ID that 'nullify scan start' prints", errInvalidScanID, args[0])
		}

		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return err
		}
		apiClient := authCtx.APIClient()

		result, err := apiClient.ListContextCloudScanScanIdStatus(ctx, api.ListContextCloudScanScanIdStatusInput{
			ScanID: args[0],
		})
		if err != nil {
			return err
		}
		if len(result.Providers) == 0 {
			output.Msg(cmd, "No cloud provider has reported on scan %s yet. A scan ID that does not exist gives the same answer.", args[0])
		}

		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return output.Print(cmd, data)
	},
}

var scanRunsCmd = &cobra.Command{
	Use:   "runs",
	Args:  noScanArgs,
	Short: "List scan runs for a scanner type",
	Long: "List historical scan runs for a repository. Use --type to select the scanner: " +
		"sast, sca (dependencies, the same as sca_dependencies), sca_containers or secrets.",
	Example: "  nullify scan runs --type sast\n" +
		"  nullify scan runs --type sca --repository-id 200000001 --limit 10\n" +
		"  nullify scan runs --type sca_containers --repository-id acme/payments-api",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		scanType, _ := cmd.Flags().GetString("type")
		limit, _ := cmd.Flags().GetInt("limit")
		if err := checkScanRunType(scanType); err != nil {
			return err
		}
		ref, err := repositoryRefFromFlag(cmd, lib.DetectRepoFullNameFromGit)
		if err != nil {
			return err
		}

		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return err
		}
		repositoryID, err := resolveRepositoryID(ctx, authCtx.APIClient(), ref)
		if err != nil {
			return err
		}

		result, err := listScanRuns(ctx, authCtx.APIClient(), scanType, repositoryID, limit)
		if err != nil {
			return err
		}

		data, err := json.Marshal(result)
		if err != nil {
			return err
		}
		return output.Print(cmd, data)
	},
}

// errInvalidScanID reports a scan ID that is not in the form that 'nullify scan start' prints.
var errInvalidScanID = errors.New("invalid scan ID")

// scanRunTypes lists the --type values of `scan runs`.
const scanRunTypes = "sast, sca, sca_dependencies, sca_containers, secrets"

// scaScanTypes maps an SCA --type to the scanType that GET /sca/scan-runs
// requires, since dependency and container scans share that endpoint.
var scaScanTypes = map[string]string{
	"sca":              "sca_dependencies",
	"sca_dependencies": "sca_dependencies",
	"sca_containers":   "sca_containers",
}

func checkScanRunType(scanType string) error {
	if _, sca := scaScanTypes[scanType]; sca || scanType == "sast" || scanType == "secrets" {
		return nil
	}
	return fmt.Errorf("invalid --type %q (must be one of: %s)", scanType, scanRunTypes)
}

// listScanRuns lists one repository's scan runs from the endpoint of the
// scanner type. A limit of 0 leaves the server default.
func listScanRuns(ctx context.Context, c *api.Client, scanType, repositoryID string, limit int) (any, error) {
	if err := checkScanRunType(scanType); err != nil {
		return nil, err
	}
	repoPtr := &repositoryID
	var limitPtr *int
	if limit > 0 {
		limitPtr = &limit
	}

	switch scanType {
	case "sast":
		return c.ListSastScanRuns(ctx, api.ListSastScanRunsInput{RepositoryID: repoPtr, Limit: limitPtr})
	case "secrets":
		return c.ListSecretsScanRuns(ctx, api.ListSecretsScanRunsInput{RepositoryID: repoPtr, Limit: limitPtr})
	default:
		scaType := scaScanTypes[scanType]
		return c.ListScaScanRuns(ctx, api.ListScaScanRunsInput{
			RepositoryID: repoPtr,
			ScanType:     &scaType,
			Limit:        limitPtr,
		})
	}
}

func init() {
	rootCmd.AddCommand(scanCmd)
	scanCmd.AddCommand(scanStartCmd)
	scanCmd.AddCommand(scanStatusCmd)
	scanCmd.AddCommand(scanRunsCmd)

	scanRunsCmd.Flags().String("type", "", "Scanner type ("+scanRunTypes+")")
	scanRunsCmd.Flags().String("repository-id", "", "Repository to list scan runs for: "+repositoryIDKinds+" (detected from the git remote if not set)")
	scanRunsCmd.Flags().Int("limit", 0, "Maximum number of scan runs to return")
	_ = scanRunsCmd.MarkFlagRequired("type")
}
