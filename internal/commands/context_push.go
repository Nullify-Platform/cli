package commands

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/upload"
	"github.com/spf13/cobra"
)

const (
	maxUploadSize          = 50 << 20 // 50 MB
	presignedUploadTimeout = 10 * time.Minute
)

// RegisterContextPushCommand adds the 'push' subcommand to the existing 'context' command.
// Must be called after RegisterContextCommands.
func RegisterContextPushCommand(parent *cobra.Command, getClient ClientFactory) {
	// Find the existing 'context' command registered by the generated code
	var contextCmd *cobra.Command
	for _, cmd := range parent.Commands() {
		if cmd.Name() == "context" {
			contextCmd = cmd
			break
		}
	}
	if contextCmd == nil {
		contextCmd = &cobra.Command{
			Use:   "context",
			Short: "Context ingestion commands",
		}
		parent.AddCommand(contextCmd)
	}

	var (
		contextType string
		repository  string
		name        string
		environment string
		branch      string
		prNumber    int
		fromPR      int
		dryRun      bool
	)

	pushCmd := &cobra.Command{
		Use:   "push [file]",
		Short: "Upload context data to Nullify",
		Long:  "Upload a single context file (Terraform plan, CI log, etc.) to Nullify for infrastructure-aware security analysis.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			filePath := args[0]

			// Validate file exists and is within size limit
			info, err := os.Stat(filePath)
			if err != nil {
				return fmt.Errorf("file not found: %s", filePath)
			}
			if info.Size() > maxUploadSize {
				return fmt.Errorf("file %s is %d MB, exceeds maximum of %d MB", filePath, info.Size()>>20, maxUploadSize>>20)
			}

			// Resolve repository: flag > env var > git auto-detect
			repo := repository
			if repo == "" {
				repo = os.Getenv("GITHUB_REPOSITORY")
			}
			if repo == "" {
				repo = lib.DetectGitContext().Repository
			}
			if repo == "" {
				return fmt.Errorf("could not detect repository — use --repository, set GITHUB_REPOSITORY, or run inside a git repo")
			}

			if branch == "" {
				branch = os.Getenv("GITHUB_REF_NAME")
			}
			if branch == "" {
				branch = lib.DetectGitContext().Branch
			}

			commitSHA := os.Getenv("GITHUB_SHA")
			if commitSHA == "" {
				commitSHA = lib.DetectGitContext().CommitSHA
			}

			// Auto-detect name from file path if not provided
			if name == "" {
				name = deriveNameFromPath(filePath)
			}

			if dryRun {
				fmt.Printf("Dry run — would upload:\n")
				fmt.Printf("  Type:        %s\n", contextType)
				fmt.Printf("  Repository:  %s\n", repo)
				fmt.Printf("  Branch:      %s\n", branch)
				fmt.Printf("  Environment: %s\n", environment)
				fmt.Printf("  Name:        %s\n", name)
				if prNumber > 0 {
					fmt.Printf("  PR:          #%d\n", prNumber)
				}
				if fromPR > 0 {
					fmt.Printf("  From PR:     #%d\n", fromPR)
				}
				fmt.Printf("  File:        %s (%d bytes)\n", filePath, info.Size())
				return nil
			}

			client, err := getClient(ctx)
			if err != nil {
				cmd.SilenceUsage = true
				return err
			}

			logger.L(ctx).Info("requesting upload credentials",
				logger.String("repository", repo),
				logger.String("contextType", contextType),
				logger.String("name", name),
			)

			files := upload.ContextFiles(time.Now())
			grant, err := client.CreateAdminContextIngest(ctx, api.CreateAdminContextIngestInput{
				ContextType: contextType,
				Repository:  repo,
				Branch:      nonzeroPointer(branch),
				Environment: nonzeroPointer(models.EndpointsContextEnvironment(environment)),
				Name:        name,
				PrNumber:    nonzeroPointer(prNumber),
				FromPR:      nonzeroPointer(fromPR),
				CommitSha:   nonzeroPointer(commitSHA),
				Files:       files,
			})
			if err != nil {
				return fmt.Errorf("failed to get upload credentials: %w", err)
			}
			metadata := upload.ContextMetadata{
				ContextType: contextType,
				Repository:  repo,
				Branch:      branch,
				Environment: environment,
				Name:        name,
				PRNumber:    prNumber,
				FromPR:      fromPR,
				CommitSHA:   commitSHA,
				CLIVersion:  logger.Version,
			}

			logger.L(ctx).Info("uploading", logger.String("file", filePath))
			location, err := sendContext(ctx, grant, filePath, metadata, files)
			if err != nil {
				return fmt.Errorf("failed to upload %s: %w", filePath, err)
			}
			fmt.Printf("Uploaded %s → %s\n", filePath, location)

			return nil
		},
	}
	preserveRuntimeUsage(pushCmd)

	pushCmd.Flags().StringVar(&contextType, "type", "", "Context type (terraform, ci_logs, config, deploy, api_spec)")
	pushCmd.Flags().StringVar(&repository, "repository", "", "Repository in org/repo format (auto-detected if omitted)")
	pushCmd.Flags().StringVar(&name, "name", "", "Logical name for this context (e.g. networking, ecs-api). Auto-detected from file path if omitted.")
	pushCmd.Flags().StringVar(&environment, "environment", "", "Deployment environment (development, staging, production, unknown)")
	pushCmd.Flags().StringVar(&branch, "branch", "", "Git branch (auto-detected if omitted)")
	pushCmd.Flags().IntVar(&prNumber, "pr-number", 0, "Pull request number")
	pushCmd.Flags().IntVar(&fromPR, "from-pr", 0, "PR number that originated this deployment (for merge-to-main uploads)")
	pushCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Log what would be uploaded without uploading")
	_ = pushCmd.MarkFlagRequired("type")

	contextCmd.AddCommand(pushCmd)
}

func nonzeroPointer[T comparable](value T) *T {
	var zero T
	if value == zero {
		return nil
	}
	return &value
}

// sendContext uploads the file with what the API granted, which is temporary
// credentials or one presigned URL for each name in files. It returns where
// the current state is.
func sendContext(ctx context.Context, grant *models.EndpointsContextIngestOutput, filePath string, metadata upload.ContextMetadata, files []string) (string, error) {
	if len(grant.Uploads) > 0 {
		presigned, err := presignedFiles(grant.Uploads, files)
		if err != nil {
			return "", err
		}
		client := &http.Client{Timeout: presignedUploadTimeout}
		if err := upload.UploadPresigned(ctx, client, filePath, metadata, presigned); err != nil {
			return "", err
		}
		return aws.ToString(grant.Bucket) + "/" + aws.ToString(grant.KeyPrefix) + files[0], nil
	}

	if err := validateContextUploadCredentials(grant); err != nil {
		return "", err
	}
	uploader := upload.NewS3Uploader(
		*grant.Credentials.AccessKeyID,
		*grant.Credentials.SecretAccessKey,
		*grant.Credentials.SessionToken,
		*grant.Region,
		*grant.Bucket,
		*grant.KeyPrefix,
		aws.ToString(grant.KmsKeyArn),
	)
	if err := uploader.Upload(ctx, filePath, metadata, files); err != nil {
		return "", err
	}
	return "s3://" + *grant.Bucket + "/" + *grant.KeyPrefix + files[0], nil
}

// presignedFiles returns the granted URL of each name in files, in the same order.
func presignedFiles(uploads []models.EndpointsContextIngestUpload, files []string) ([]upload.PresignedFile, error) {
	urls := make(map[string]string, len(uploads))
	for _, granted := range uploads {
		urls[aws.ToString(granted.File)] = aws.ToString(granted.URL)
	}

	presigned := make([]upload.PresignedFile, 0, len(files))
	for _, file := range files {
		if urls[file] == "" {
			return nil, fmt.Errorf("the API returned no upload URL for %s", file)
		}
		presigned = append(presigned, upload.PresignedFile{File: file, URL: urls[file]})
	}
	return presigned, nil
}

func validateContextUploadCredentials(out *models.EndpointsContextIngestOutput) error {
	if out.Credentials == nil ||
		aws.ToString(out.Credentials.AccessKeyID) == "" ||
		aws.ToString(out.Credentials.SecretAccessKey) == "" ||
		aws.ToString(out.Credentials.SessionToken) == "" ||
		aws.ToString(out.Region) == "" ||
		aws.ToString(out.Bucket) == "" ||
		aws.ToString(out.KeyPrefix) == "" {
		return fmt.Errorf("the API returned incomplete context upload credentials")
	}
	return nil
}

// deriveNameFromPath extracts a logical name from the file path.
// e.g. "infrastructure/networking/plan.json" → "infrastructure/networking"
// e.g. "plan.json" → "root"
func deriveNameFromPath(filePath string) string {
	dir := filepath.Dir(filePath)
	if dir == "." || dir == "/" || dir == "" {
		return "root"
	}
	// Clean and normalize
	return filepath.ToSlash(filepath.Clean(dir))
}
