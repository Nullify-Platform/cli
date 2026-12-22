package cmd

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/remotehosts"
	"github.com/spf13/cobra"
)

func newHostsCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "hosts",
		Short: "Manage remote dev machines for Nullify agent sessions",
		Long:  "Register your own SSH dev machines in ~/.nullify/remote-hosts.json, check their readiness, and bootstrap the Nullify daemon.",
	}

	var (
		sshDest      string
		transport    string
		remoteBin    string
		defaultDir   string
		defaultAgent string
		envFlags     []string
	)
	addCmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Register or update a remote dev host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(sshDest) == "" {
				return usageError("--ssh <user@host> is required")
			}
			envMap := make(map[string]string, len(envFlags))
			for _, pair := range envFlags {
				k, v, ok := strings.Cut(pair, "=")
				if !ok || strings.TrimSpace(k) == "" {
					return usageError("invalid --env %q: use KEY=VALUE", pair)
				}
				envMap[strings.TrimSpace(k)] = v
			}

			store, err := remotehosts.DefaultStore()
			if err != nil {
				return err
			}
			cfg, err := store.Add(remotehosts.HostConfig{
				Name:         args[0],
				SSH:          sshDest,
				Transport:    transport,
				RemoteBin:    remoteBin,
				DefaultDir:   defaultDir,
				DefaultAgent: defaultAgent,
				Env:          envMap,
			})
			if err != nil {
				return usageError("%v", err)
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, cfg)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved host %s (%s, transport=%s)\n", cfg.Name, cfg.SSH, cfg.Transport)
			return nil
		},
	}
	addCmd.Flags().StringVar(&sshDest, "ssh", "", "SSH destination (for example user@devbox)")
	addCmd.Flags().StringVar(&transport, "transport", remotehosts.TransportDaemon, "session transport (daemon or tmux)")
	addCmd.Flags().StringVar(&remoteBin, "remote-bin", "nullify", "path to nullify binary on the remote host")
	addCmd.Flags().StringVar(&defaultDir, "dir", "", "default working directory on the remote host")
	addCmd.Flags().StringVar(&defaultAgent, "agent", "", "default coding agent (claude-code, codex, cursor-agent, antigravity, gateway)")
	addCmd.Flags().StringArrayVar(&envFlags, "env", nil, "environment variable KEY=VALUE to pass to sessions (repeatable)")

	var listJSON bool
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List registered remote dev hosts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := remotehosts.DefaultStore()
			if err != nil {
				return err
			}
			hosts, err := store.List()
			if err != nil {
				return err
			}
			if hosts == nil {
				hosts = []remotehosts.HostConfig{}
			}
			if format := resolvedOutputFormat(cmd, listJSON); format != "table" {
				return printStructuredData(cmd, format, hosts)
			}
			if len(hosts) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No remote hosts configured. Run 'nullify hosts add <name> --ssh <user@host>'.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tSSH\tTRANSPORT\tDEFAULT DIR\tDEFAULT AGENT")
			for _, h := range hosts {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.Name, h.SSH, h.Transport, h.DefaultDir, h.DefaultAgent)
			}
			return tw.Flush()
		},
	}
	listCmd.Flags().BoolVar(&listJSON, "json", false, "output hosts as JSON")

	var doctorJSON bool
	doctorCmd := &cobra.Command{
		Use:   "doctor <name>",
		Short: "Check SSH reachability, daemon status, tmux, and coding CLIs on a remote host",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := remotehosts.DefaultStore()
			if err != nil {
				return err
			}
			cfg, err := store.Get(args[0])
			if err != nil {
				return err
			}
			report := remotehosts.Doctor(cmd.Context(), cfg, nil)
			if format := resolvedOutputFormat(cmd, doctorJSON); format != "table" {
				return printStructuredData(cmd, format, report)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintf(tw, "Host: %s (%s, transport=%s)\n\n", report.Host, report.SSH, report.Transport)
			fmt.Fprintln(tw, "CHECK\tSTATUS\tDETAIL")
			for _, chk := range report.Checks {
				status := "FAIL"
				if chk.OK {
					status = "OK"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\n", chk.Name, status, chk.Detail)
			}
			return tw.Flush()
		},
	}
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "output doctor report as JSON")

	var installService, installCLI bool
	installDaemonCmd := &cobra.Command{
		Use:   "install-daemon <name>",
		Short: "Start the Nullify daemon on a remote host over SSH",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := remotehosts.DefaultStore()
			if err != nil {
				return err
			}
			cfg, err := store.Get(args[0])
			if err != nil {
				return err
			}
			out, err := remotehosts.InstallDaemonWithOptions(cmd.Context(), cfg, remotehosts.InstallDaemonOptions{
				InstallService: installService,
				InstallCLI:     installCLI,
			}, nil)
			if err != nil {
				return err
			}
			if out != "" {
				fmt.Fprintln(cmd.OutOrStdout(), out)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Daemon started on %s (%s).\n", cfg.Name, cfg.SSH)
			}
			return nil
		},
	}
	installDaemonCmd.Flags().BoolVar(&installService, "service", false, "also install and enable systemd/launchd user service on the remote host")
	installDaemonCmd.Flags().BoolVar(&installCLI, "install-cli", false, "install the Nullify CLI on the remote host if missing")

	removeCmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove a remote host from ~/.nullify/remote-hosts.json",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := remotehosts.DefaultStore()
			if err != nil {
				return err
			}
			if err := store.Remove(args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed host %s.\n", args[0])
			return nil
		},
	}

	root.AddCommand(addCmd, listCmd, doctorCmd, installDaemonCmd, removeCmd)
	return root
}
