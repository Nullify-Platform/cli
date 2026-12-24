package cmd

import (
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/spf13/cobra"
)

func addAgentHookCommands(root *cobra.Command) {
	hook := &cobra.Command{
		Use:    "hook <event>",
		Short:  "Send one claude-code hook call to the Nullify daemon",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			daemon.RunClaudeHook(cmd.Context(), args[0], cmd.InOrStdin(), cmd.OutOrStdout(), os.Getenv)
			return nil
		},
	}

	var session string
	channel := &cobra.Command{
		Use:    "channel",
		Short:  "Run the claude-code channel relay to the Nullify daemon",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			sock := os.Getenv(daemon.ClaudeSocketEnv)
			if sock == "" || session == "" {
				return errors.New("the channel relay needs --session and " + daemon.ClaudeSocketEnv)
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return daemon.RunClaudeChannel(ctx, sock, session, cmd.InOrStdin(), cmd.OutOrStdout())
		},
	}
	channel.Flags().StringVar(&session, "session", "", "daemon session id")

	root.AddCommand(hook, channel)
}
