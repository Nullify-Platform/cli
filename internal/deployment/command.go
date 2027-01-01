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

// Option customizes the selfhosted command group.
type Option func(*operator.Options)

// WithRootFlags bridges top-level --host and --output flags into selfhosted.
func WithRootFlags(fn func() (host, output string)) Option {
	return func(o *operator.Options) {
		o.RootFlags = fn
	}
}

// WithPrepareHost configures a callback run once the selfhosted host is resolved.
func WithPrepareHost(fn func(ctx context.Context, host string) error) Option {
	return func(o *operator.Options) {
		o.PrepareHost = fn
	}
}

// NewCommand returns `nullify selfhosted`, also named
// `nullify self-hosted`. The licence check, the usage export and the object
// store probe run in the cluster, with the api image of the installed release.
// The commands that read GET /admin/install use the API token of --host.
func NewCommand(tokens TokenFlags, opts ...Option) *cobra.Command {
	cfg := operator.Options{
		Use:        "selfhosted",
		Aliases:    []string{"self-hosted"},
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
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return operator.New(cfg)
}
