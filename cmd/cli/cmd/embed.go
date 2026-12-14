package cmd

import (
	"context"
	"io"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/chatui"
	"github.com/nullify-platform/cli/internal/logger"
)

// Embedding runs the commands of this CLI inside another binary that adds
// commands of its own.
type Embedding struct {
	// Version is the version of the binary. It replaces the version of this
	// CLI in --version, the logs and the chat.
	Version string
	// Update updates the binary for 'update'. The embedding binary is not a
	// release of this CLI, so neither 'update' nor the background update
	// installs a release of this CLI.
	Update func(ctx context.Context, w io.Writer) error
	// Chat changes the options of the terminal chat before it opens, for
	// example to add models that run on another backend.
	Chat func(ctx context.Context, opts chatui.Options) (chatui.Options, error)
}

var embedding *Embedding

// Embed configures the commands of this CLI for an embedding binary and
// returns the root command. Add the binary's own commands to it, then run
// ExecuteContext. Call Embed once, before ExecuteContext.
func Embed(e Embedding) *cobra.Command {
	embedding = &e
	if e.Version != "" {
		logger.Version = e.Version
		rootCmd.Version = e.Version
	}
	if e.Update != nil {
		updateCmd.Long = "Update this binary to its latest build."
		updateCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Hidden = true })
		updateCmd.RunE = func(cmd *cobra.Command, _ []string) error {
			return e.Update(cmd.Context(), cmd.OutOrStdout())
		}
	}
	return rootCmd
}

// ExecuteContext runs the root command with ctx, as Execute does.
func ExecuteContext(ctx context.Context) error {
	return execute(ctx)
}

func embeddedChat(ctx context.Context, opts chatui.Options) (chatui.Options, error) {
	if embedding == nil || embedding.Chat == nil {
		return opts, nil
	}
	return embedding.Chat(ctx, opts)
}
