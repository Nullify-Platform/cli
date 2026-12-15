// Package deployment adds the commands that install and operate a self-hosted
// Nullify release on Kubernetes.
package deployment

import (
	"context"
	"fmt"

	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/selfhosted/operator"
	"github.com/spf13/cobra"
)

// TokenFlags returns the values of the --nullify-token and --github-token
// flags of the root command.
type TokenFlags func() (nullifyToken, githubToken string)

// NewCommand returns `nullify selfhosted`, also named `nullify k8s` and
// `nullify self-hosted`. The licence check, the usage export and the object
// store probe run in the cluster, with the api image of the installed release.
// The commands that read GET /admin/install use the API token of --host.
func NewCommand(tokens TokenFlags) *cobra.Command {
	return operator.New(operator.Options{
		Use:        "selfhosted",
		Aliases:    []string{"k8s", "self-hosted"},
		CLIVersion: logger.Version,
		API: func(ctx context.Context, host string) (string, string, error) {
			key, err := lib.SanitizeNullifyHost(host)
			if err != nil {
				return "", "", fmt.Errorf("--host %q: %w", host, err)
			}
			nullifyToken, githubToken := tokens()
			token, err := lib.GetNullifyToken(ctx, key, nullifyToken, githubToken)
			if err != nil {
				return "", "", err
			}
			return instance.BaseURL(key), token, nil
		},
	})
}
