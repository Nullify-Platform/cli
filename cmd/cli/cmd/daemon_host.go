package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/nullify-platform/cli/selfhosted/profile"
)

// daemonUpdateCheck is how often a running daemon looks whether an update is
// due. claimAutoUpdate limits how often one starts.
const daemonUpdateCheck = 30 * time.Minute

// daemonBinary returns the path that this daemon was started from. It does not
// resolve a symbolic link, because a package manager moves the link to the new
// version.
func daemonBinary() (string, error) {
	if path, err := exec.LookPath(os.Args[0]); err == nil {
		if path, err = filepath.Abs(path); err == nil {
			return path, nil
		}
	}
	return os.Executable()
}

// keepDaemonUpdated installs new releases while the daemon runs, under the
// rules of the automatic update of a command, but also without a terminal, as
// under systemd. The daemon restarts into a new release when no session runs.
func keepDaemonUpdated(ctx context.Context) {
	if !backgroundUpdateAllowed(isReleaseBuild(), true, os.LookupEnv) || profile.SelectedAirgapped("") {
		return
	}
	tick := time.NewTicker(daemonUpdateCheck)
	defer tick.Stop()
	for {
		start, err := claimAutoUpdate(io.Discard, time.Now(), true)
		if err != nil {
			daemonLogf("ERROR look for a new version: " + err.Error())
		}
		if start {
			startBackgroundUpdate(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// keepRequiredApprovals stores the setting of --require-approvals.
func keepRequiredApprovals(required bool) error {
	if !required {
		return nil
	}
	store, err := agentlink.DefaultStore()
	if err != nil {
		return err
	}
	return store.UpdateConfig(func(cfg *agentlink.Config) { cfg.RequireApprovals = true })
}

const (
	approvalsRequired = "required"
	approvalsOptional = "optional"
)

func approvalsText(required bool, consent string) string {
	switch {
	case required:
		return "required: each agent on this machine asks before it acts"
	case consent == agentlink.ConsentRefused:
		return "optional: the person who starts a session chooses. Claude Code always asks, because the owner refused to run it without approvals"
	}
	return "optional: the person who starts a session chooses"
}

func newDaemonApprovalsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "approvals [required|optional]",
		Short: "Show or choose whether each agent on this machine must ask before it acts",
		Long: "With 'required', every new agent session on this machine asks before it acts, whatever Nullify or the person who starts it chose. " +
			"With 'optional', the start of a session chooses. 'optional' also forgets a refusal to run Claude Code without approvals, so Claude Code asks the owner again. " +
			"Sessions that run keep their mode.",
		Example:   "  nullify daemon approvals\n  nullify daemon approvals required",
		Args:      cobra.MaximumNArgs(1),
		ValidArgs: []string{approvalsRequired, approvalsOptional},
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := agentlink.DefaultStore()
			if err != nil {
				return err
			}
			if len(args) == 1 {
				if args[0] != approvalsRequired && args[0] != approvalsOptional {
					return usageError("choose %s or %s", approvalsRequired, approvalsOptional)
				}
				if err := store.UpdateConfig(func(cfg *agentlink.Config) {
					cfg.RequireApprovals = args[0] == approvalsRequired
					if !cfg.RequireApprovals && cfg.ClaudeConsent == agentlink.ConsentRefused {
						cfg.ClaudeConsent = ""
					}
				}); err != nil {
					return err
				}
			}
			cfg, err := store.LoadConfig()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Approvals are "+approvalsText(cfg.RequireApprovals, cfg.ClaudeConsent)+".")
			return err
		},
	}
}

func newDaemonRestartCmd(baseDir *string) *cobra.Command {
	var now bool
	cmd := &cobra.Command{
		Use:   "restart",
		Short: "Restart the daemon when no session runs",
		Long:  "Restart the daemon, for example after an update. It waits until no session runs, so no agent loses its work. It stops nothing when the binary is missing or does not run. --now ends the sessions that run.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := daemonClient(*baseDir)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			res, err := c.Restart(cmd.Context(), daemon.RestartRequest{Now: now})
			if err != nil {
				return err
			}
			if len(res.WaitsFor) > 0 {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "The daemon restarts when these sessions end: %s. Use --now to end them.\n", strings.Join(res.WaitsFor, ", "))
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "The daemon restarts now.")
			return err
		},
	}
	cmd.Flags().BoolVar(&now, "now", false, "end the sessions that run and restart at once")
	return cmd
}

func daemonClient(baseDir string) (*daemon.Client, error) {
	if baseDir == "" {
		var err error
		if baseDir, err = daemon.DefaultBaseDir(); err != nil {
			return nil, err
		}
	}
	return daemon.NewLocalClient(daemon.SocketPath(baseDir), baseDir), nil
}

// daemonState is what `nullify daemon status` prints.
type daemonState struct {
	daemon.DaemonStatus
	Host  *daemon.HostStatus `json:"host,omitempty"`
	Links []agentlink.State  `json:"links"`
}

func loadDaemonState(ctx context.Context, baseDir string) (daemonState, error) {
	status, err := daemon.CheckStatus(ctx, baseDir)
	if err != nil {
		return daemonState{}, err
	}
	st := daemonState{DaemonStatus: status, Links: []agentlink.State{}}
	if !status.Running {
		return st, nil
	}
	c, err := daemonClient(status.BaseDir)
	if err != nil {
		return st, err
	}
	defer func() { _ = c.Close() }()
	agent, err := c.AgentStatus(ctx)
	if err != nil {
		return st, err
	}
	st.Host, st.Links = &agent.Host, agent.Links
	return st, nil
}

func runDaemonStatus(cmd *cobra.Command, baseDir string, asJSON bool) error {
	st, err := loadDaemonState(cmd.Context(), baseDir)
	if err != nil {
		return err
	}
	if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
		return printStructuredData(cmd, format, st)
	}
	_, err = io.WriteString(cmd.OutOrStdout(), daemonStateText(st))
	return err
}

func daemonStateText(st daemonState) string {
	var b strings.Builder
	line := func(name, value string) { fmt.Fprintf(&b, "%-11s %s\n", name+":", value) }
	if !st.Running {
		line("Status", "stopped")
		line("Socket", st.SocketPath)
		return b.String()
	}

	line("Status", "running")
	line("PID", fmt.Sprint(st.PID))
	line("Version", st.Host.Version)
	line("Epoch", st.Epoch)
	line("Socket", st.SocketPath)
	line("Sessions", fmt.Sprintf("%d, %d running", st.Sessions, len(st.Host.Running)))
	line("Agents", strings.Join(st.Host.Backends, ", "))
	line("Approvals", approvalsText(st.Host.RequiresApprovals, st.Host.ClaudeConsent))
	line("Roots", orDefault(strings.Join(st.Host.AllowedRoots, ", "), "none: Nullify cannot start a session here"))
	line("Browser", orDefault(st.Host.Browser, "none"))
	for _, l := range st.Links {
		line("Link", linkText(l))
	}
	if st.Host.Restart != "" {
		line("Restart", st.Host.Restart+"; it waits for "+orDefault(strings.Join(st.Host.Running, ", "), "no session"))
	}
	b.WriteString("\nRun 'nullify daemon doctor' to check for problems.\n")
	return b.String()
}

func linkText(l agentlink.State) string {
	text := l.Instance + " " + l.Phase
	if l.LastError != "" {
		text += ", last error: " + l.LastError
		if l.LastErrorAt != nil {
			text += " at " + l.LastErrorAt.Local().Format(time.RFC3339)
		}
	}
	return text
}

func newDaemonDoctorCmd(baseDir *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check that Nullify can start and show agent sessions on this machine",
		Long:  "Check the daemon, its version, the enrolment and link of this machine, the folders, agents and browser that sessions use. Each failed check says what to do. The command exits 1 when a check fails.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := loadDaemonState(cmd.Context(), *baseDir)
			if err != nil {
				return err
			}
			store, err := agentlink.DefaultStore()
			if err != nil {
				return err
			}
			enrolments, err := store.List()
			if err != nil {
				return err
			}
			cfg, err := store.LoadConfig()
			if err != nil {
				return err
			}
			checks := daemonChecks(st, enrolments, cfg, logger.Version, time.Now())

			if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
				err = printStructuredData(cmd, format, checks)
			} else {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), seccmd.DoctorText(checks))
			}
			if err != nil {
				return err
			}
			failed := len(slices.DeleteFunc(slices.Clone(checks), func(c seccmd.DoctorCheck) bool { return c.OK }))
			if failed > 0 {
				return withExitCode(1, fmt.Errorf("%d of %d checks failed", failed, len(checks)))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output as JSON")
	return cmd
}

// daemonChecks says what works for agent sessions on this machine, and what to
// do about the rest.
func daemonChecks(st daemonState, enrolments []agentlink.Enrolment, cfg agentlink.Config, version string, now time.Time) []seccmd.DoctorCheck {
	var checks []seccmd.DoctorCheck
	check := func(name string, ok bool, good, bad string) {
		detail := good
		if !ok {
			detail = bad
		}
		checks = append(checks, seccmd.DoctorCheck{Name: name, OK: ok, Detail: detail})
	}

	check("enrolment", len(enrolments) > 0, fmt.Sprintf("this machine is enrolled on %d instance(s)", len(enrolments)),
		"this machine is not enrolled; run 'nullify agent enroll'")
	for _, e := range enrolments {
		check("host token", now.Before(e.ExpiresAt), "valid for "+e.Instance+" until "+e.ExpiresAt.Local().Format(time.RFC3339),
			"expired for "+e.Instance+"; run 'nullify agent enroll' again")
	}
	check("roots", len(cfg.AllowedRoots) > 0, "Nullify may start sessions under "+strings.Join(cfg.AllowedRoots, ", "),
		"no folder is allowed, so Nullify cannot start a session here; run 'nullify agent roots add <dir>'")
	for _, root := range cfg.AllowedRoots {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			check("roots", false, "", root+" is not a folder; run 'nullify agent roots remove "+root+"'")
		}
	}
	check("sync", cfg.SyncLevel != agentwire.SyncMetadata, "this machine lets Nullify show transcripts, terminals and browsers",
		"sync is 'metadata', so Nullify shows no transcript, terminal or browser; run 'nullify agent sync full' to allow them")

	check("daemon", st.Running, fmt.Sprintf("running as pid %d", st.PID), "not running; run 'nullify daemon start', or 'nullify daemon install-service' to keep it running")
	if st.Host == nil {
		return checks
	}
	check("version", st.Host.Version == version, version,
		"the daemon runs "+st.Host.Version+" and this command is "+version+"; run 'nullify daemon restart'")
	for _, l := range st.Links {
		check("link", l.Phase == agentlink.PhaseConnected, "connected to "+l.Instance, linkText(l)+linkAdvice(l.Phase))
	}
	check("agents", len(st.Host.Backends) > 1, strings.Join(st.Host.Backends, ", "),
		"the daemon finds no coding agent on its PATH, so only the Nullify agent runs; install one, then restart the daemon from a shell that finds it")
	check("browser", st.Host.Browser != "", st.Host.Browser,
		"the daemon finds no Chrome or Chromium, so sessions have no browser; install one or set NULLIFY_CHROME to its path, then run 'nullify daemon restart'")
	return checks
}

func linkAdvice(phase string) string {
	switch phase {
	case agentlink.PhaseRevoked, agentlink.PhaseExpired:
		return "; run 'nullify agent enroll' again"
	case agentlink.PhaseUnsupported:
		return "; this Nullify installation does not support linked machines, or needs an update"
	}
	return "; the daemon tries again by itself. Check the network and the proxy when this stays"
}

var errNoRoot = errors.New("not a folder")

// allowedRoot returns the real path of a folder that a person allows.
func allowedRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return "", fmt.Errorf("allowed root %s: %w", dir, err)
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return "", fmt.Errorf("allowed root %s: %w", abs, errNoRoot)
	}
	return abs, nil
}

func allowRoots(cfg *agentlink.Config, roots []string) {
	for _, root := range roots {
		if !slices.Contains(cfg.AllowedRoots, root) {
			cfg.AllowedRoots = append(cfg.AllowedRoots, root)
		}
	}
}
