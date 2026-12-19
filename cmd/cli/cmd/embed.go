package cmd

import (
	"context"
	"errors"
	"io"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/chatui"
)

// Embedding runs the commands of this CLI inside another binary that adds
// commands of its own.
type Embedding struct {
	// Version is the version of the binary, shown by --version. The commands keep the version of this CLI in
	// the requests they send and in the version policy of an organisation, because they run its code.
	Version string
	// Update updates the binary for 'update'. The embedding binary is not a release of this CLI, so neither
	// 'update' nor the background update installs a release of this CLI. Without Update, 'update' is hidden and
	// refuses to run.
	Update func(ctx context.Context, w io.Writer) error
	// Chat changes the options of the terminal chat before it opens, for example to add models that run on
	// another backend. When it returns an error, the chat does not open.
	Chat func(ctx context.Context, opts chatui.Options) (chatui.Options, error)
}

var embedding *Embedding

// Embed configures the commands of this CLI for an embedding binary and returns the root command. Add the binary's
// own commands to it, then run ExecuteContext. Call Embed once, before ExecuteContext.
func Embed(e Embedding) *cobra.Command {
	embedding = &e
	if e.Version != "" {
		rootCmd.Version = e.Version
	}

	update := e.Update
	if update == nil {
		updateCmd.Hidden = true
		update = func(context.Context, io.Writer) error {
			return errors.New("this binary does not update itself with 'update'")
		}
	}
	updateCmd.Long = "Update this binary to its latest build."
	updateCmd.ResetFlags()
	updateCmd.RunE = func(cmd *cobra.Command, _ []string) error {
		return update(cmd.Context(), cmd.OutOrStdout())
	}
	return rootCmd
}

// ExecuteContext runs the root command with ctx, as Execute does.
func ExecuteContext(ctx context.Context) error {
	return executeWithFirewall(ctx)
}

// embeddedChat runs the chat hook of the embedding binary on opts. It closes the session of opts when the hook fails
// or replaces it.
func embeddedChat(ctx context.Context, opts chatui.Options) (chatui.Options, error) {
	if embedding == nil || embedding.Chat == nil {
		return opts, nil
	}
	changed, err := embedding.Chat(ctx, opts)
	if err != nil || changed.Session != opts.Session {
		if opts.Session != nil {
			opts.Session.Close()
		}
	}
	return changed, err
}
