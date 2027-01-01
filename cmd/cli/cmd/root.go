package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/commands"
	"github.com/nullify-platform/cli/internal/deployment"
	"github.com/nullify-platform/cli/internal/gatewayclient"
	"github.com/nullify-platform/cli/internal/guestcli"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/review"
	"github.com/spf13/cobra"
)

var wrapRuntimeCommands sync.Once
var commandOutputDefaults map[*cobra.Command]commandOutput

type commandOutput struct {
	silenceErrors bool
	silenceUsage  bool
}

var (
	host      string
	caBundle  string
	orgFlag   string
	modeFlag  string
	verbose   bool
	debug     bool
	quiet     bool
	noColor   bool
	outputFmt string

	nullifyToken string
	githubToken  string

	getAPIClient commands.ClientFactory
)

var rootCmd = &cobra.Command{
	Use:   "nullify",
	Short: "Nullify CLI - autonomous AI workforce for product security",
	Long: "Nullify CLI provides access to the Nullify API for security scanning, findings management, and automation.\n\n" +
		"Run nullify in a terminal to sign in for the first time or open chat.\n" +
		"Use 'nullify auth login' for browser sign-in or 'nullify init' to also set up AI tools.",
	Version:           logger.Version,
	PersistentPreRunE: prepareCommand,
}

func prepareCommand(cmd *cobra.Command, _ []string) error {
	if flag := cmd.Flags().Lookup("output"); flag != nil && flag.Changed && flag == cmd.Root().PersistentFlags().Lookup("output") {
		switch outputFmt {
		case "table", "json", "yaml":
		case review.FormatText, review.FormatMarkdown, review.FormatGitHub:
			if cmd.Name() != "review" || cmd.Parent() != cmd.Root() {
				return usageError("only nullify review writes %s", outputFmt)
			}
		case "sarif":
			if cmd.Parent() == scanCmd {
				return usageError("scan commands support json, table or yaml")
			}
		default:
			return usageError("unknown output format %q: choose json, table, yaml or sarif", outputFmt)
		}
	}
	if flag := cmd.Flags().Lookup("mode"); flag != nil && flag.Changed && flag == cmd.Root().PersistentFlags().Lookup("mode") {
		if _, err := auth.ParsePersonaMode(modeFlag); err != nil {
			return usageError("invalid --mode %q: choose dev, sec, or workforce", modeFlag)
		}
	}
	if noColor || os.Getenv("NO_COLOR") != "" {
		_ = os.Setenv("NO_COLOR", "1")
	}

	ctx, err := setupLogger(cmd.Context())
	if err != nil {
		return fmt.Errorf("configure logger: %w", err)
	}
	cmd.Root().SetContext(ctx)
	cmd.SetContext(ctx)

	if err := applyManagedSettings(ctx, cmd); err != nil {
		return err
	}

	bundle, err := configuredCABundle(ctx)
	if err != nil {
		return err
	}
	if bundle != "" {
		if err := client.TrustCABundle(bundle); err != nil {
			return withExitCode(1, err)
		}
	}
	if !inGuest() {
		autoUpdate(cmd)
	}
	return nil
}

func Execute() error {
	return executeWithFirewall(context.Background())
}

func executeWithFirewall(ctx context.Context) error {
	args, err := firewallArgs(os.Args)
	if err != nil {
		fmt.Fprintln(rootCmd.ErrOrStderr(), err)
		return err
	}
	if args != nil {
		rootCmd.SetArgs(args)
	}
	return execute(ctx)
}

func execute(ctx context.Context) error {
	wrapRuntimeCommands.Do(func() {
		if inGuest() {
			guestcli.Apply(rootCmd)
		}
		refuseUnknownSubcommands(rootCmd)
		commandOutputDefaults = captureCommandOutput(rootCmd)
		setRuntimeErrorBehavior(rootCmd)
	})
	resetCommandOutput(rootCmd, commandOutputDefaults)
	rootCmd.SetContext(ctx)
	defer func() {
		logger.Close(rootCmd.Context())
	}()

	rootCmd.SilenceUsage = false
	rootCmd.SilenceErrors = false
	return rootCmd.Execute()
}

func setRuntimeErrorBehavior(cmd *cobra.Command) {
	if cmd.RunE != nil {
		run := cmd.RunE
		keepUsage := commands.PreservesRuntimeUsage(cmd)
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			err := run(cmd, args)
			if err == nil {
				return nil
			}
			// An answer from the API is not a mistake in the flags or the arguments, so the usage would only bury it.
			var apiErr *apierror.APIError
			if !keepUsage || errors.As(err, &apiErr) {
				cmd.SilenceUsage = true
			}
			return &terminalError{err: err, hint: olderServerHint(cmd.Context(), err)}
		}
	}
	for _, child := range cmd.Commands() {
		setRuntimeErrorBehavior(child)
	}
}

func captureCommandOutput(cmd *cobra.Command) map[*cobra.Command]commandOutput {
	defaults := map[*cobra.Command]commandOutput{
		cmd: {
			silenceErrors: cmd.SilenceErrors,
			silenceUsage:  cmd.SilenceUsage,
		},
	}
	for _, child := range cmd.Commands() {
		for command, output := range captureCommandOutput(child) {
			defaults[command] = output
		}
	}
	return defaults
}

func resetCommandOutput(
	cmd *cobra.Command,
	defaults map[*cobra.Command]commandOutput,
) {
	if output, ok := defaults[cmd]; ok {
		cmd.SilenceErrors = output.silenceErrors
		cmd.SilenceUsage = output.silenceUsage
	}
	for _, child := range cmd.Commands() {
		resetCommandOutput(child, defaults)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&host, "host", "", "Nullify Cloud (nullify.ai), dedicated instance (acme.nullify.ai) or self-hosted API (https://nullify.example.com/api)")
	rootCmd.PersistentFlags().StringVar(&caBundle, "ca-bundle", "", "PEM file of extra certificate authorities to trust, for a self-hosted install behind a private CA (default $NULLIFY_CA_BUNDLE, then the one saved at sign-in)")
	rootCmd.PersistentFlags().StringVar(&orgFlag, "org", "", "Organization to run as, by name or id, when your login covers several (see 'nullify org list')")
	rootCmd.PersistentFlags().StringVar(&modeFlag, "mode", "", "Persona mode: dev (Developer), sec (Security Engineer), or workforce (Workforce) (default $NULLIFY_MODE, saved config, or your profile)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose logging")
	rootCmd.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "Enable debug logging")
	rootCmd.PersistentFlags().StringVarP(&outputFmt, "output", "o", "", "Output format (table in a terminal, json in a pipe, yaml, or sarif for findings)")
	rootCmd.PersistentFlags().StringVar(&nullifyToken, "nullify-token", "", "Nullify API token")
	rootCmd.PersistentFlags().StringVar(&githubToken, "github-token", "", "GitHub user token to exchange for a Nullify token (Nullify Cloud, in GitHub Actions)")
	rootCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "Suppress informational output")
	rootCmd.PersistentFlags().BoolVar(&noColor, "no-color", false, "Disable colored output")

	// Respect NO_COLOR env var (https://no-color.org/)
	if os.Getenv("NO_COLOR") != "" {
		noColor = true
	}

	getAPIClient = func(ctx context.Context) (*api.Client, error) {
		if gatewayclient.Enabled() {
			gc, err := gatewayclient.NewFromEnv()
			if err != nil {
				return nil, err
			}
			return gc.NewAPIClient(), nil
		}
		authCtx, err := resolveCommandAuth(ctx)
		if err != nil {
			return nil, err
		}
		return authCtx.APIClient(), nil
	}

	commands.RegisterScanFileCommand(secretsCmd)
	if _, launcher := userFirewallArgs(os.Args); launcher {
		return
	}

	commands.RegisterAPICommands(apiCmd, getAPIClient)
	commands.RegisterContextPushCommand(apiCmd, getAPIClient)
	commands.ApplyContextCommandDefaults(apiCmd, getAPIClient)
	// Register pentest and bughunt subcommands from generated DAST commands
	commands.RegisterPentestSubcommands(pentestCmd, getAPIClient)
	commands.RegisterBughuntSubcommands(bughuntCmd, getAPIClient)

	// Hand-written workflow — not generated from OpenAPI. Reads verdicts from
	// scpm's /scpm/dependencies/query/batch. Wired at top level (not under
	// apiCmd) so `nullify deps analyze` reads naturally in CI scripts.
	commands.RegisterDepsAnalyzeCommand(rootCmd, getAPIClient)

	attachContextHookCmd(hooksCmd)
	rootCmd.AddCommand(
		selfhostedCommand(),
		newGatewayCmd(),
		newDaemonCmd(),
		newHostsCmd(),
		newUsageCmd(),
	)
	commands.ApplySurfaceDecisions(rootCmd, commands.Decisions)
	rootCmd.SetHelpFunc(lazyHelp)
	rootCmd.SetUsageFunc(lazyUsage)
	cobra.OnInitialize(func() {
		if embedding == nil {
			applyHelp(rootCmd)
		}
	})
}

func resolvePersonaMode() (auth.PersonaMode, error) {
	return resolvePersonaModeFor(profileUserType(localCachedProfile()))
}

func resolvePersonaModeFor(serverUserType string) (auth.PersonaMode, error) {
	if strings.TrimSpace(modeFlag) != "" {
		mode, err := auth.ParsePersonaMode(modeFlag)
		if err != nil {
			return "", usageError("invalid --mode %q: choose dev, sec, or workforce", modeFlag)
		}
		return mode, nil
	}
	if envMode := strings.TrimSpace(os.Getenv("NULLIFY_MODE")); envMode != "" {
		mode, err := auth.ParsePersonaMode(envMode)
		if err != nil {
			return "", usageError("invalid NULLIFY_MODE %q: choose dev, sec, or workforce", envMode)
		}
		return mode, nil
	}
	fallback := auth.ModeForUserType(serverUserType)
	if fallback == "" {
		fallback = auth.ModeDev
	}
	mode, err := auth.ResolveMode("", fallback)
	if err != nil {
		return fallback, nil
	}
	return mode, nil
}

// selfhostedCommand returns nullify selfhosted with the token flags of the
// root command.
func selfhostedCommand() *cobra.Command {
	return deployment.NewCommand(
		func() (string, string) { return nullifyToken, githubToken },
		deployment.WithRootFlags(func() (string, string) { return host, outputFmt }),
		deployment.WithPrepareHost(trustSavedCABundleForHost),
	)
}

// trustSavedCABundleForHost loads the CA bundle saved at sign-in for rawHost
// when no explicit --ca-bundle, NULLIFY_CA_BUNDLE, or managed CA bundle is set.
func trustSavedCABundleForHost(_ context.Context, rawHost string) error {
	path, _, err := enteredCABundle()
	if err != nil || path != "" {
		return err
	}
	if managedSettings.Present() && managedSettings.CABundle != "" {
		return nil
	}
	selected, err := lib.SanitizeNullifyHost(rawHost)
	if err != nil {
		return nil
	}
	saved, err := auth.CABundleFor(selected)
	if err != nil {
		return fmt.Errorf("read the CA bundle saved for %s: %w", selected, err)
	}
	if saved == "" {
		return nil
	}
	if _, err := os.Stat(saved); err != nil {
		return fmt.Errorf("CA bundle from the sign-in to %s (give --ca-bundle with the new path to 'nullify auth login' to replace it): %w", selected, err)
	}
	return client.TrustCABundle(saved)
}

// Root returns the root command, with every subcommand registered.
func Root() *cobra.Command {
	return rootCmd
}

func setupLogger(ctx context.Context) (context.Context, error) {
	logLevel := "warn"
	if verbose {
		logLevel = "info"
	}
	if debug {
		logLevel = "debug"
	}

	return logger.ConfigureDevelopmentLogger(ctx, logLevel)
}

func resolveHostE(ctx context.Context) (string, error) {
	if host != "" {
		sanitized, err := lib.SanitizeNullifyHost(host)
		if err != nil {
			return "", withExitCode(1, fmt.Errorf("invalid host %q, %s: %w", host, hostFormats, err))
		}
		return sanitized, nil
	}

	// An invalid host is an error, never a reason to use another one: the
	// token would go to a host the user did not name.
	if envHost := os.Getenv("NULLIFY_HOST"); envHost != "" {
		sanitized, err := lib.SanitizeNullifyHost(envHost)
		if err != nil {
			return "", withExitCode(1, fmt.Errorf("invalid NULLIFY_HOST %q, %s: %w", envHost, hostFormats, err))
		}
		return sanitized, nil
	}

	cfg, err := auth.LoadConfig()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read ~/.nullify/config.json: %w", err)
	}
	if err == nil && cfg.Host != "" {
		sanitized, err := lib.SanitizeNullifyHost(cfg.Host)
		if err != nil {
			return "", withExitCode(1, fmt.Errorf("invalid host %q in ~/.nullify/config.json, %s: %w", cfg.Host, hostFormats, err))
		}
		return sanitized, nil
	}

	if managedSettings.Present() && managedSettings.Defaults.Host != "" {
		return lib.SanitizeNullifyHost(managedSettings.Defaults.Host)
	}
	return "", authError("%w. Run 'nullify auth login' for app.nullify.ai or 'nullify init' to choose a different address.", errNoHost)
}

// hostFormats names the host forms --host, NULLIFY_HOST and the config accept.
const hostFormats = "must be nullify.ai, <your-instance>.nullify.ai or the https address of your self-hosted install's API"

// errNoHost reports that no --host, NULLIFY_HOST or configured host was set,
// as opposed to one that was set and is invalid.
var errNoHost = errors.New("no host configured")

func getNullifyClientE(ctx context.Context) (*client.NullifyClient, error) {
	authCtx, err := resolveCommandToken(ctx)
	if err != nil {
		return nil, err
	}
	return authCtx.Client(), nil
}
