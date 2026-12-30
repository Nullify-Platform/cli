package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"slices"

	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/nullify-platform/cli/internal/sessions"
	"github.com/spf13/cobra"
)

func init() { rootCmd.AddCommand(sessionCommand()) }

func sessionCommand() *cobra.Command {
	var server, transport, agent, directory string
	var detach, yes, viaGateway, approvals, listJSON bool
	root := &cobra.Command{
		Use:   "session",
		Short: "Manage native coding agent sessions locally or over SSH (daemon or tmux)",
		Long:  "Run a native coding agent on a local or remote dev machine using the resumable Nullify daemon transport (default for daemon-configured hosts in ~/.nullify/remote-hosts.json) or tmux.",
	}
	root.PersistentFlags().StringVar(&server, "server", "local", "local, host alias from ~/.nullify/remote-hosts.json, or SSH destination such as user@builder")
	root.PersistentFlags().StringVar(&transport, "transport", "", "session transport (daemon or tmux; defaults to host config or tmux)")

	run := func(cmd *cobra.Command, args []string) error {
		if !sessions.ValidTransport(transport) {
			return usageError("invalid --transport %q: choose daemon or tmux", transport)
		}

		effectiveServer := server
		effectiveTransport := transport
		if server != "local" {
			if store, err := remotehosts.DefaultStore(); err == nil {
				if hc, ok, lErr := store.LookupByNameOrSSH(server); lErr == nil && ok {
					effectiveServer = hc.SSH
					if effectiveTransport == "" {
						effectiveTransport = hc.Transport
					}
				}
			}
		}
		if effectiveTransport == "" {
			effectiveTransport = sessions.TransportTmux
		}

		if managedSettings.Present() &&
			!slices.Contains(managedSettings.AllowedSessionServers, server) &&
			!slices.Contains(managedSettings.AllowedSessionServers, effectiveServer) {
			return usageError("your organization must allow %q in allowedSessionServers for native agent sessions", server)
		}

		r := sessions.Request{
			Action:     cmd.Name(),
			Agent:      agent,
			Directory:  directory,
			Transport:  transport,
			ViaGateway: viaGateway,
			Approvals:  approvals,
		}
		if len(args) > 0 {
			r.Name = args[0]
		}
		if r.Action == "stop" && !yes {
			return usageError("pass --yes to stop the session and its running work")
		}
		if effectiveTransport == sessions.TransportTmux && (r.Action == "attach" || r.Action == "new" && !detach) && !chatTerminal() {
			return usageError("attach needs a terminal. Use --detach with new to start in the background")
		}

		ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
		defer cancel()
		c := sessions.Client{
			Server:    server,
			Transport: transport,
			In:        cmd.InOrStdin(),
			Out:       cmd.OutOrStdout(),
			Err:       cmd.ErrOrStderr(),
		}
		if r.Action == "list" {
			if format := resolvedOutputFormat(cmd, listJSON); format != "table" {
				items, err := c.ListStructured(ctx)
				if err != nil {
					return err
				}
				if items == nil {
					items = []sessions.SessionSummary{}
				}
				return printStructuredData(cmd, format, items)
			}
		}
		if err := c.Do(ctx, r); err != nil {
			return err
		}
		if r.Action == "new" && !detach {
			if effectiveTransport == sessions.TransportDaemon {
				fmt.Fprintf(cmd.ErrOrStderr(), "Started %s on %s via daemon. Press Ctrl+C or type /detach to disconnect.\n", r.Name, server)
			} else {
				fmt.Fprintf(cmd.ErrOrStderr(), "Started %s on %s. Detach with Ctrl+B then D.\n", r.Name, server)
			}
			return c.Do(ctx, sessions.Request{Action: "attach", Name: r.Name, Transport: transport})
		}
		return nil
	}

	start := &cobra.Command{Use: "new <name>", Short: "Start a native coding agent session", Args: cobra.ExactArgs(1), RunE: run}
	start.Flags().StringVar(&agent, "agent", "", "native CLI to run (claude-code, codex, cursor-agent, antigravity, or gateway)")
	start.Flags().StringVar(&directory, "dir", ".", "working directory on the execution host")
	start.Flags().BoolVar(&detach, "detach", false, "start the session in the background")
	start.Flags().BoolVar(&approvals, "approvals", false, "make the agent ask before it acts (daemon transport; with tmux the agent uses its own settings)")
	start.Flags().BoolVar(&viaGateway, "via-gateway", false, "route agent model requests through the Nullify AI Gateway")

	stop := &cobra.Command{Use: "stop <name>", Short: "Terminate a session and its running work", Args: cobra.ExactArgs(1), RunE: run}
	stop.Flags().BoolVar(&yes, "yes", false, "confirm termination")

	listCmd := &cobra.Command{Use: "list", Short: "List native sessions", Args: cobra.NoArgs, RunE: run}
	listCmd.Flags().BoolVar(&listJSON, "json", false, "output sessions as JSON")

	root.AddCommand(
		start,
		stop,
		listCmd,
		&cobra.Command{Use: "attach <name>", Short: "Open a running session and reconnect automatically after an SSH interruption", Args: cobra.ExactArgs(1), RunE: run},
	)
	return root
}
