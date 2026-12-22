package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/daemon"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
)

func agentUserAgent() string { return "Nullify-CLI/" + logger.Version }

func addAgentHostCommands(root *cobra.Command) {
	var code, label string
	var makeDefault bool
	enrollCmd := &cobra.Command{
		Use:   "enroll",
		Short: "Enrol this machine as an agent host",
		Long: "Enrol this machine so the Nullify daemon links it to Nullify. On a laptop, enrolment uses your login and only you " +
			"may drive its sessions remotely. On a server, pass --code with an enrolment code from Settings > Agent hosts; " +
			"server operators then drive it. The host token is stored in ~/.nullify/agent/host.json (mode 0600).\n\n" +
			agentHostServerRequirement,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAgentEnroll(cmd, code, label, makeDefault)
		},
	}
	enrollCmd.Flags().StringVar(&code, "code", "", "enrolment code for a server host (from Settings > Agent hosts)")
	enrollCmd.Flags().StringVar(&label, "label", "", "name to show for this host (default: the hostname)")
	enrollCmd.Flags().BoolVar(&makeDefault, "default", false, "send the sessions you start on this machine to this instance (the first enrolment is the default)")

	var statusJSON bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show the enrolment and agent link state of this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAgentStatus(cmd, statusJSON)
		},
	}
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "output as JSON")

	unenrollCmd := &cobra.Command{
		Use:   "unenroll",
		Short: "Remove this machine's enrolment for the current instance",
		Long:  "Delete the local host token. The daemon stops its agent link within 15 seconds. Revoke the host in Settings > Agent hosts to end it on the server too.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			host, err := resolveHostE(cmd.Context())
			if err != nil {
				return err
			}
			store, err := agentlink.DefaultStore()
			if err != nil {
				return err
			}
			if err := store.Delete(host); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Removed the agent host enrolment for %s.\n", instance.Key(host))
			cfg, err := store.LoadConfig()
			if err != nil {
				return err
			}
			if instance.Key(cfg.DefaultInstance) == instance.Key(host) {
				cfg.DefaultInstance = ""
				if err := store.SaveConfig(cfg); err != nil {
					return err
				}
			}
			enrolments, err := store.List()
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(out, localSessionsLine(cfg, enrolments))
			return nil
		},
	}

	root.AddCommand(enrollCmd, statusCmd, unenrollCmd, newAgentRootsCmd(), newAgentSyncCmd())
}

// enrolled reports whether host is one of the enrolments.
func enrolled(enrolments []agentlink.Enrolment, host string) bool {
	key := instance.Key(host)
	return host != "" && slices.ContainsFunc(enrolments, func(e agentlink.Enrolment) bool { return e.Instance == key })
}

// localSessionsLine says which instance gets the sessions the user starts
// on this machine.
func localSessionsLine(cfg agentlink.Config, enrolments []agentlink.Enrolment) string {
	switch to := agentlink.DefaultInstance(cfg, enrolments); {
	case to != "":
		return "Sessions you start on this machine go to " + to + "."
	case len(enrolments) == 0:
		return "Sessions you start on this machine stay on this machine: it is not enrolled."
	default:
		return "Sessions you start on this machine go to no instance. Choose one with 'nullify agent enroll --default'."
	}
}

// errEnrolKind means Nullify enrolled this machine as another kind of host
// than the enrolment asked for.
var errEnrolKind = errors.New("the enrolment reply does not match this enrolment")

// enrolmentKind decides the kind of host this machine enrols as: a server
// with an enrolment code, else a laptop of the signed-in user. A reply that
// names another kind, or a laptop reply with no owner, is refused, so a
// server fault cannot give others control of a laptop.
func enrolmentKind(withCode bool, tok agentlink.HostToken) (string, error) {
	want := agentlink.KindLaptop
	if withCode {
		want = agentlink.KindServer
	}
	if tok.Kind != "" && tok.Kind != want {
		return "", fmt.Errorf("%w: Nullify named a %s host, and this enrolment is for a %s", errEnrolKind, tok.Kind, want)
	}
	if want == agentlink.KindLaptop && tok.OwnerUserID == "" {
		return "", fmt.Errorf("%w: Nullify did not name the owner of this laptop", errEnrolKind)
	}
	return want, nil
}

func runAgentEnroll(cmd *cobra.Command, code, label string, makeDefault bool) error {
	ctx := cmd.Context()
	store, err := agentlink.DefaultStore()
	if err != nil {
		return err
	}
	info := daemon.LocalHostInfo()
	details := agentlink.HostDetails{Hostname: info.Hostname, Platform: info.Platform, CLIVersion: info.CLIVersion, Backends: info.Backends, Label: label}

	var (
		host string
		tok  agentlink.HostToken
	)
	if code != "" {
		if host, err = resolveHostE(ctx); err != nil {
			return err
		}
		tok, err = agentlink.NewAPI(host, agentUserAgent()).Redeem(ctx, code, details)
	} else {
		authCtx, aerr := resolveCommandAuth(ctx)
		if aerr != nil {
			return aerr
		}
		host = authCtx.DataHost
		tok, err = agentlink.NewAPI(host, agentUserAgent()).Enroll(ctx, authCtx.Token, authCtx.QueryParams, details)
	}
	if err != nil {
		return enrollError(err)
	}
	kind, err := enrolmentKind(code != "", tok)
	if err != nil {
		return withExitCode(1, err)
	}

	now := time.Now().UTC()
	e := agentlink.Enrolment{
		Instance:    instance.Key(host),
		HostID:      tok.HostID,
		Kind:        kind,
		OwnerUserID: tok.OwnerUserID,
		Token:       tok.HostToken,
		IssuedAt:    now,
		ExpiresAt:   tok.ExpiresAt,
		EnrolledAt:  now,
	}
	if err := store.Save(e); err != nil {
		return err
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	enrolments, err := store.List()
	if err != nil {
		return err
	}
	if makeDefault || !enrolled(enrolments, cfg.DefaultInstance) {
		cfg.DefaultInstance = e.Instance
		if err := store.SaveConfig(cfg); err != nil {
			return err
		}
	}
	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Enrolled %s as %s host %s on %s.\n", info.Hostname, kind, e.HostID, e.Instance)
	_, _ = fmt.Fprintf(out, "Backends found: %v\n", info.Backends)
	_, _ = fmt.Fprintln(out, localSessionsLine(cfg, enrolments))
	_, _ = fmt.Fprintln(out, "Remote session starts are off until you allow a folder: nullify agent roots add <dir>")
	_, _ = fmt.Fprintln(out, "Run 'nullify daemon start' (or restart it) to link this machine.")
	return nil
}

func enrollError(err error) error {
	switch {
	case errors.Is(err, agentlink.ErrUnsupported):
		return withExitCode(1, err)
	case errors.Is(err, agentlink.ErrCodeRefused):
		return withExitCode(1, fmt.Errorf("%w; ask an admin for a new code in Settings > Agent hosts", err))
	case errors.Is(err, agentlink.ErrLoginRefused):
		return authError("%w. Run 'nullify auth login' and try again", err)
	default:
		return err
	}
}

type agentStatusView struct {
	Enrolments []agentStatusEnrolment `json:"enrolments"`
	Config     agentlink.Config       `json:"config"`
	Daemon     string                 `json:"daemon"`
	Links      []agentlink.State      `json:"links"`
}

type agentStatusEnrolment struct {
	Instance  string    `json:"instance"`
	HostID    string    `json:"hostId"`
	Kind      string    `json:"kind"`
	Owner     string    `json:"ownerUserId,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func runAgentStatus(cmd *cobra.Command, asJSON bool) error {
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
	view := agentStatusView{Enrolments: []agentStatusEnrolment{}, Config: cfg, Links: []agentlink.State{}}
	for _, e := range enrolments {
		view.Enrolments = append(view.Enrolments, agentStatusEnrolment{Instance: e.Instance, HostID: e.HostID, Kind: e.Kind, Owner: e.OwnerUserID, ExpiresAt: e.ExpiresAt})
	}
	view.Daemon, view.Links = daemonAgentStatus(cmd.Context())

	out := cmd.OutOrStdout()
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
	}
	if len(view.Enrolments) == 0 {
		_, _ = fmt.Fprintln(out, "This machine is not enrolled. Run 'nullify agent enroll'.")
		return nil
	}
	for _, e := range view.Enrolments {
		_, _ = fmt.Fprintf(out, "%-28s host %s (%s), token valid until %s\n", e.Instance, e.HostID, e.Kind, e.ExpiresAt.Local().Format(time.RFC3339))
	}
	_, _ = fmt.Fprintf(out, "This host allows sync: %s (Nullify uses the stricter of this and the organization setting)\n", orDefault(cfg.SyncLevel, agentwire.SyncFull))
	_, _ = fmt.Fprintf(out, "Allowed roots for remote starts: %s\n", rootsText(cfg.AllowedRoots))
	_, _ = fmt.Fprintln(out, localSessionsLine(cfg, enrolments))
	_, _ = fmt.Fprintf(out, "Daemon: %s\n", view.Daemon)
	for _, l := range view.Links {
		line := fmt.Sprintf("Link %s: %s", l.Instance, l.Phase)
		if l.SyncLevel != "" {
			line += ", sync " + l.SyncLevel
		}
		if l.LastError != "" {
			line += ", last error: " + l.LastError
		}
		_, _ = fmt.Fprintln(out, line)
	}
	return nil
}

func daemonAgentStatus(ctx context.Context) (string, []agentlink.State) {
	base, err := daemon.DefaultBaseDir()
	if err != nil {
		return "unknown: " + err.Error(), []agentlink.State{}
	}
	c := daemon.NewLocalClient(filepath.Join(base, "daemon.sock"), base)
	defer func() { _ = c.Close() }()
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := c.AgentStatus(cctx)
	if err != nil {
		return "not reachable (" + err.Error() + ")", []agentlink.State{}
	}
	return "running", resp.Links
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

func rootsText(roots []string) string {
	if len(roots) == 0 {
		return "none"
	}
	return fmt.Sprint(roots)
}

func newAgentRootsCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "roots",
		Short: "Choose the folders where Nullify may start sessions on this machine",
		Long:  "Remote session starts run only in a folder under an allowed root. There are no allowed roots by default.",
	}
	update := func(cmd *cobra.Command, fn func(agentlink.Config) agentlink.Config) error {
		store, err := agentlink.DefaultStore()
		if err != nil {
			return err
		}
		cfg, err := store.LoadConfig()
		if err != nil {
			return err
		}
		cfg = fn(cfg)
		if err := store.SaveConfig(cfg); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Allowed roots: %s\n", rootsText(cfg.AllowedRoots))
		return nil
	}
	add := &cobra.Command{
		Use:   "add <dir>",
		Short: "Allow remote session starts under a folder",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			if dir, err = filepath.EvalSymlinks(dir); err != nil {
				return fmt.Errorf("allowed root %s: %w", args[0], err)
			}
			if st, err := os.Stat(dir); err != nil || !st.IsDir() {
				return fmt.Errorf("allowed root %s is not a folder", dir)
			}
			return update(cmd, func(c agentlink.Config) agentlink.Config {
				if !slices.Contains(c.AllowedRoots, dir) {
					c.AllowedRoots = append(c.AllowedRoots, dir)
				}
				return c
			})
		},
	}
	remove := &cobra.Command{
		Use:   "remove <dir>",
		Short: "Stop remote session starts under a folder",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := filepath.Abs(args[0])
			if err != nil {
				return err
			}
			resolved, rerr := filepath.EvalSymlinks(dir)
			return update(cmd, func(c agentlink.Config) agentlink.Config {
				c.AllowedRoots = slices.DeleteFunc(c.AllowedRoots, func(r string) bool { return r == dir || (rerr == nil && r == resolved) })
				return c
			})
		},
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List the allowed roots",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return update(cmd, func(c agentlink.Config) agentlink.Config { return c })
		},
	}
	root.AddCommand(add, remove, list)
	return root
}

func newAgentSyncCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "sync <metadata|full>",
		Short:     "Choose how much of each session this machine sends to Nullify",
		Long:      "metadata sends status, tool names, approvals and timing, never transcript text. full also sends the transcript and allows terminal and browser streams. The stricter of this and the organization setting applies.",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{agentwire.SyncMetadata, agentwire.SyncFull},
		RunE: func(cmd *cobra.Command, args []string) error {
			level := args[0]
			if level != agentwire.SyncMetadata && level != agentwire.SyncFull {
				return withExitCode(2, fmt.Errorf("sync level must be %s or %s", agentwire.SyncMetadata, agentwire.SyncFull))
			}
			store, err := agentlink.DefaultStore()
			if err != nil {
				return err
			}
			cfg, err := store.LoadConfig()
			if err != nil {
				return err
			}
			cfg.SyncLevel = level
			if err := store.SaveConfig(cfg); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Sync level set to %s. The daemon applies it on its next connection.\n", level)
			return nil
		},
	}
}
