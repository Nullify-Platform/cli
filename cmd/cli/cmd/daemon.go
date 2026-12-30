package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/spf13/cobra"
)

func newDaemonCmd() *cobra.Command {
	var baseDir string
	var chromeProfile string

	root := &cobra.Command{
		Use:   "daemon",
		Short: "Manage the Nullify local agent daemon and resumable stdio bridge",
		Long:  "Run and manage the zero-tmux Nullify agent daemon so coding agents keep running across SSH disconnects and resume with zero lost events.",
	}
	root.PersistentFlags().StringVar(&baseDir, "dir", "", "daemon state directory (default ~/.nullify/daemon)")
	var requireApprovals bool
	addApprovalsFlag := func(cmd *cobra.Command) {
		cmd.Flags().BoolVar(&requireApprovals, "require-approvals", false, "make each agent on this machine ask before it acts, and keep that setting (see 'nullify daemon approvals')")
	}
	root.PersistentFlags().StringVar(&chromeProfile, "chrome-profile", "", "persistent Chrome profile name under ~/.nullify/agent/chrome-profiles/<name> (default $NULLIFY_CHROME_PROFILE or config.json)")

	var foreground bool
	var background bool
	startCmd := &cobra.Command{
		Use:   "start",
		Short: "Start the Nullify agent daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if foreground && background {
				return errors.New("--foreground and --background cannot be set together")
			}
			if err := keepRequiredApprovals(requireApprovals); err != nil {
				return err
			}
			if foreground {
				return runDaemonForeground(cmd, baseDir, chromeProfile)
			}
			status, err := daemon.StartBackground(cmd.Context(), "", baseDir)
			if err != nil {
				return err
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, status)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Daemon running (pid=%d, socket=%s, epoch=%s)\n", status.PID, status.SocketPath, status.Epoch)
			return nil
		},
	}
	startCmd.Flags().BoolVar(&foreground, "foreground", false, "run the daemon in the foreground instead of detaching")
	startCmd.Flags().BoolVar(&background, "background", false, "detach the daemon into the background (default)")

	addApprovalsFlag(startCmd)

	stopCmd := &cobra.Command{
		Use:   "stop",
		Short: "Stop the running Nullify agent daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := daemon.StopLocalDaemon(cmd.Context(), baseDir); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Daemon stopped.")
			return nil
		},
	}

	var statusJSON bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show whether the daemon runs, its links, its settings and what it waits for",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDaemonStatus(cmd, baseDir, statusJSON)
		},
	}
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "output daemon status as JSON")

	var stdioMode bool
	var autoStart bool
	var guestMode bool
	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the daemon listener or a stateless NDJSON stdio bridge for SSH",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if guestMode && stdioMode {
				return errors.New("--guest and --stdio cannot be set together")
			}
			if guestMode {
				return runDaemonGuest(cmd, baseDir)
			}
			if stdioMode {
				ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
				defer cancel()
				return daemon.ServeStdio(ctx, daemon.StdioOptions{
					BaseDir:   baseDir,
					AutoStart: autoStart,
				}, cmd.InOrStdin(), cmd.OutOrStdout())
			}
			if err := keepRequiredApprovals(requireApprovals); err != nil {
				return err
			}
			return runDaemonForeground(cmd, baseDir, chromeProfile)
		},
	}
	addApprovalsFlag(serveCmd)
	serveCmd.Flags().BoolVar(&stdioMode, "stdio", false, "bridge NDJSON over stdin/stdout to daemon.sock (for ssh -T)")
	serveCmd.Flags().BoolVar(&autoStart, "auto-start", true, "automatically start the daemon if not running in --stdio mode")
	serveCmd.Flags().BoolVar(&guestMode, "guest", false, "run the session of a sandbox guest from the NULLIFY_AGENT_* environment, with no login or host token")

	var dryRun, noEnable bool
	installCmd := &cobra.Command{
		Use:   "install-service",
		Short: "Install a systemd user unit (Linux) or launchd agent (macOS) for the daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := keepRequiredApprovals(requireApprovals && !dryRun); err != nil {
				return err
			}
			res, err := daemon.InstallService(cmd.Context(), daemon.ServiceInstallOptions{
				BaseDir: baseDir,
				DryRun:  dryRun,
				Enable:  !noEnable,
			})
			if err != nil {
				return err
			}
			if dryRun {
				if format := resolvedOutputFormat(cmd, false); format != "table" {
					return printStructuredData(cmd, format, res)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "# %s\n%s", res.Path, res.Content)
				return nil
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, res)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Installed %s service at %s (enabled=%v)\n", res.Platform, res.Path, res.Enabled)
			if res.LingerNote != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "Note: %s\n", res.LingerNote)
			}
			return nil
		},
	}
	addApprovalsFlag(installCmd)
	installCmd.Flags().BoolVar(&dryRun, "dry-run", false, "print the generated service file without writing or enabling it")
	installCmd.Flags().BoolVar(&noEnable, "no-enable", false, "write the service file without calling systemctl/launchctl")

	var sessionsJSON bool
	sessionsCmd := &cobra.Command{
		Use:   "sessions",
		Short: "List sessions managed by the local daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dir := baseDir
			if dir == "" {
				var err error
				dir, err = daemon.DefaultBaseDir()
				if err != nil {
					return err
				}
			}
			c := daemon.NewLocalClient(daemon.SocketPath(dir), dir)
			sessions, err := c.ListSessions(cmd.Context())
			if err != nil {
				return err
			}
			if sessions == nil {
				sessions = []daemon.SessionInfo{}
			}
			if format := resolvedOutputFormat(cmd, sessionsJSON); format != "table" {
				return printStructuredData(cmd, format, sessions)
			}
			if len(sessions) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No daemon sessions.")
				return nil
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tAGENT\tSTATUS\tSEQ\tWORKDIR")
			for _, s := range sessions {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", s.ID, s.Agent, s.Status, s.LastSeq, s.WorkDir)
			}
			return tw.Flush()
		},
	}
	sessionsCmd.Flags().BoolVar(&sessionsJSON, "json", false, "output sessions as JSON")

	processHostCmd := &cobra.Command{
		Use:    "process-host <socket>",
		Short:  "Run the shell commands of one in-process agent session (started by the daemon)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return daemon.ServeProcessHost(args[0], os.Stdin, os.Stdout)
		},
	}
	processRunCmd := &cobra.Command{
		Use:                "process-run <socket> -- <command> [args...]",
		Short:              "Run one command under the process host of a session (started by the agent)",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) < 3 || args[1] != "--" {
				return usageError("usage: nullify daemon process-run <socket> -- <command> [args...]")
			}
			os.Exit(daemon.RunInProcessHost(args[0], args[2:]))
			return nil
		},
	}

	root.AddCommand(newDaemonSubscriptionsCmd(), newDaemonLoginCmd(), newDaemonApprovalsCmd(), newDaemonRestartCmd(&baseDir), newDaemonDoctorCmd(&baseDir))
	root.AddCommand(startCmd, stopCmd, statusCmd, serveCmd, installCmd, sessionsCmd, processHostCmd, processRunCmd)
	return root
}

func daemonLogf(m string) {
	_, _ = fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().UTC().Format(time.RFC3339), m)
}

// runDaemonGuest runs the daemon in a sandbox guest. It reads no login, host
// token or model key, and connects only to the loopback addresses of the
// session relay.
func runDaemonGuest(cmd *cobra.Command, baseDir string) error {
	g, err := daemon.LoadGuest(os.Environ())
	if err != nil {
		return err
	}
	if err := daemon.ApplyGuestEnv(); err != nil {
		return err
	}
	srv, err := daemon.NewServer(daemon.ServerOptions{BaseDir: baseDir, NullifyAgent: guestNullifyAgent(g), Logf: daemonLogf})
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := srv.Start(); err != nil {
		return err
	}
	defer func() {
		if err := srv.Stop(); err != nil {
			daemonLogf(fmt.Sprintf("stop the guest daemon: %v", err))
		}
	}()

	return srv.RunGuest(ctx, g, agentlink.FindChrome())
}

func daemonGatewayUpstream(ctx context.Context, store agentlink.Store) *daemon.GatewayUpstream {
	up := &daemon.GatewayUpstream{
		UserAgent: agentUserAgent(),
		HasHostAuth: func() bool {
			enrolments, err := store.List()
			return err == nil && len(enrolments) > 0
		},
		MintSessionToken: func(tctx context.Context, linkInstance, remoteID string) (daemon.HostGatewayToken, error) {
			enrolment, err := store.Load(linkInstance)
			if err != nil {
				return daemon.HostGatewayToken{}, err
			}
			tok, err := agentlink.NewAPI(enrolment.Instance, agentUserAgent()).GatewayToken(tctx, enrolment.Token, remoteID)
			if err != nil {
				return daemon.HostGatewayToken{}, err
			}
			tenant, err := tok.RoutingTenant(remoteID)
			if err != nil {
				return daemon.HostGatewayToken{}, err
			}
			if enrolment.TenantID != "" && tenant != enrolment.TenantID {
				return daemon.HostGatewayToken{}, errors.New("gateway tenant does not match enrollment")
			}
			return daemon.HostGatewayToken{
				TenantID:  tenant,
				Token:     tok.Token,
				ExpiresAt: tok.ExpiresAt,
				BaseURL:   instance.BaseURL(enrolment.Instance),
			}, nil
		},
	}
	if authCtx, err := resolveCommandToken(ctx); err == nil {
		authHost := authCtx.AuthHost
		dataHost := authCtx.DataHost
		up.BaseURL = instance.BaseURL(dataHost)
		up.Token = func(tctx context.Context) (string, error) {
			return lib.GetNullifyToken(tctx, authHost, nullifyToken, githubToken)
		}
		up.Refresh = func(tctx context.Context) (string, error) {
			return lib.RefreshNullifyToken(tctx, authHost, nullifyToken, githubToken)
		}
		up.QueryParams = authCtx.QueryParams
	}
	return up
}

// runDaemonForeground runs the daemon until a signal stops it. When a restart
// is due, the new binary takes the place of this process.
func runDaemonForeground(cmd *cobra.Command, baseDir, chromeProfileFlag string) error {
	exe, err := daemonBinary()
	if err != nil {
		return err
	}
	restart, err := serveDaemon(cmd, baseDir, chromeProfileFlag, exe)
	if err != nil || !restart {
		return err
	}
	daemonLogf("the daemon starts again from " + exe)
	return daemon.Reexec(exe)
}

func serveDaemon(cmd *cobra.Command, baseDir, chromeProfileFlag, exe string) (restart bool, err error) {
	logf := daemonLogf
	store, err := agentlink.DefaultStore()
	if err != nil {
		return false, err
	}
	cfg, _ := store.LoadConfig()
	profile := cmp.Or(strings.TrimSpace(chromeProfileFlag), strings.TrimSpace(os.Getenv("NULLIFY_CHROME_PROFILE")), strings.TrimSpace(cfg.ChromeProfile))

	srv, err := daemon.NewServer(daemon.ServerOptions{
		BaseDir:         baseDir,
		NullifyAgent:    daemonNullifyAgent(),
		Logf:            logf,
		Agents:          &store,
		ChromeProfile:   profile,
		GatewayUpstream: daemonGatewayUpstream(cmd.Context(), store),
	})
	if err != nil {
		return false, err
	}
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var cdp agentlink.CDPLauncher
	if chrome := agentlink.FindChromeWithProfile(profile); chrome != nil {
		cdp = chrome
	}
	srv.StartAgentLinks(ctx, store, agentUserAgent(), cdp)

	var desktopPaths daemon.DesktopIPCPaths
	defaultBase, _ := daemon.DefaultBaseDir()
	if baseDir == "" || (defaultBase != "" && filepath.Clean(baseDir) == filepath.Clean(defaultBase)) {
		desktopPaths, err = daemon.DefaultDesktopIPCPaths()
	} else {
		desktopPaths = daemon.DesktopIPCPathsInDir(filepath.Join(baseDir, "desktop"))
	}
	if err == nil {
		if desktopSrv, derr := daemon.NewDesktopIPCServer(desktopPaths, daemon.DesktopIPCOptions{
			ListSessions:  srv.SessionIDs,
			AgentSessions: srv.ListSessions,
			AgentStatus:   srv.AgentStatus,
			OnShutdown:    cancel,
		}); derr == nil {
			desktopDone := make(chan struct{})
			go func() {
				defer close(desktopDone)
				_ = desktopSrv.Run(ctx)
			}()
			defer func() {
				cancel()
				<-desktopDone
			}()
		}
	}

	due := make(chan bool, 1)
	go func() {
		due <- srv.AwaitRestart(ctx, exe)
		cancel()
	}()
	go keepDaemonUpdated(ctx)

	err = srv.Serve(ctx)
	cancel()
	return <-due, err
}
