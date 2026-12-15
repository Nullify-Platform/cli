package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"slices"

	"github.com/nullify-platform/cli/internal/sessions"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(sessionCommand()) }

func sessionCommand() *cobra.Command {
	var server, agent, directory string
	var detach, yes bool
	root := &cobra.Command{Use: "session", Short: "Manage native coding agent terminals in tmux locally or over SSH",
		Long: "Run a native agent with its own account, tools and permissions on the selected machine. Install tmux, nullify and the agent there. Detach with Ctrl+B then D. Use an SSH alias with noninteractive authentication for automatic reconnect."}
	root.PersistentFlags().StringVar(&server, "server", "local", "local or SSH destination, for example user@builder")
	run := func(cmd *cobra.Command, args []string) error {
		if managedSettings.Present() && !slices.Contains(managedSettings.AllowedSessionServers, server) {
			return usageError("your organization must allow %q in allowedSessionServers for native agent sessions", server)
		}
		r := sessions.Request{Action: cmd.Name(), Agent: agent, Directory: directory}
		if len(args) > 0 {
			r.Name = args[0]
		}
		if r.Action == "stop" && !yes {
			return usageError("pass --yes to stop the session and its running work")
		}
		if (r.Action == "attach" || r.Action == "new" && !detach) && !chatTerminal() {
			return usageError("attach needs a terminal. Use --detach with new to start in the background")
		}
		ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer cancel()
		c := sessions.Client{Server: server, In: cmd.InOrStdin(), Out: cmd.OutOrStdout(), Err: cmd.ErrOrStderr()}
		if err := c.Do(ctx, r); err != nil {
			return err
		}
		if r.Action == "new" && !detach {
			fmt.Fprintf(cmd.ErrOrStderr(), "Started %s on %s. Detach with Ctrl+B then D.\n", r.Name, server)
			return c.Do(ctx, sessions.Request{Action: "attach", Name: r.Name})
		}
		return nil
	}
	start := &cobra.Command{Use: "new <name>", Short: "Start a Claude Code or Codex session", Args: cobra.ExactArgs(1), RunE: run}
	start.Flags().StringVar(&agent, "agent", "", "native CLI to run (claude-code or codex)")
	start.Flags().StringVar(&directory, "dir", ".", "working directory on the execution host")
	start.Flags().BoolVar(&detach, "detach", false, "start the session in the background")
	stop := &cobra.Command{Use: "stop <name>", Short: "Terminate a session and its running work", Args: cobra.ExactArgs(1), RunE: run}
	stop.Flags().BoolVar(&yes, "yes", false, "confirm termination")
	root.AddCommand(start, stop, &cobra.Command{Use: "list", Short: "List native sessions", Args: cobra.NoArgs, RunE: run},
		&cobra.Command{Use: "attach <name>", Short: "Open a running session and reconnect after an SSH interruption", Args: cobra.ExactArgs(1), RunE: run})
	return root
}
