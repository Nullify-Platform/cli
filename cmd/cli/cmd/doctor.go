package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check the CLI setup: sign-in, network, server features, MCP and repository",
	Long: `Check that the CLI can work: the sign-in and when the token expires, the API host and its latency, the
features of the server, whether MCP clients can start nullify mcp serve, and whether Nullify monitors the
repository of the git remote. Each failed check says what to do. The command exits 1 when a check fails.`,
	Example: "  nullify doctor\n  nullify doctor -o json",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		checks := seccmd.Doctor(cmd.Context(), doctorDeps(cmd.Context()))

		data, err := json.Marshal(checks)
		if err != nil {
			return err
		}
		if err := printView(cmd, data, func() (string, error) { return seccmd.DoctorText(checks), nil }); err != nil {
			return err
		}

		failed := 0
		for _, c := range checks {
			if !c.OK {
				failed++
			}
		}
		if failed > 0 {
			return withExitCode(1, fmt.Errorf("%d of %d checks failed", failed, len(checks)))
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
}

// doctorDeps builds the dependencies of the checks. A sign-in that fails makes the checks that need it fail with
// the sign-in error; the other checks still run.
func doctorDeps(ctx context.Context) seccmd.DoctorDeps {
	deps := seccmd.DoctorDeps{
		Repo:     lib.DetectRepoFullNameFromGit,
		LookPath: exec.LookPath,
	}
	if home, err := os.UserHomeDir(); err == nil {
		deps.Home = home
	}

	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		deps.Token = func(context.Context) (string, error) { return "", err }
		deps.Capabilities = func(context.Context) (chat.General, error) { return chat.General{}, err }
		deps.Client = func(context.Context) (*api.Client, error) { return nil, err }
		if hosts, hostErr := resolveCommandHosts(ctx); hostErr == nil {
			deps.BaseURL = instance.BaseURL(hosts.DataHost)
		}
		return deps
	}

	deps.BaseURL = instance.BaseURL(authCtx.DataHost)
	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	deps.Token = getToken
	deps.Client = func(context.Context) (*api.Client, error) { return authCtx.APIClient(), nil }
	deps.Capabilities = func(ctx context.Context) (chat.General, error) {
		httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, getToken, refreshToken)
		if err != nil {
			return chat.General{}, err
		}
		rest := &chat.REST{
			BaseURL:    deps.BaseURL,
			HTTPClient: httpClient,
			Query:      authCtx.QueryParams,
			UserAgent:  "Nullify-CLI/" + logger.Version,
			RetryDelay: 500 * time.Millisecond,
		}
		return rest.EnsureGeneral(ctx)
	}
	return deps
}
