package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/wizard"
	"github.com/spf13/cobra"
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Manage authentication",
	Long:  "Authenticate with the Nullify API, manage credentials and tokens.",
}

var loginCmd = &cobra.Command{
	Use:   "login",
	Short: "Log in to Nullify",
	Long: `Sign in with the same account you use in the Nullify web app.
For app.nullify.ai, run nullify auth login. If you already have a saved host,
use --host nullify.ai to switch back to the shared sign-in page.

For a dedicated instance, use its dashboard address. For self-hosted
Kubernetes, use the HTTPS API URL from your administrator, including /api
for the default Helm ingress. Give --ca-bundle for a private CA; the CLI saves it with the host.

Return to this terminal after sign-in and choose an organization if asked.
Over SSH, open the printed link. If the final page fails to load, paste the
full 127.0.0.1 URL into the waiting terminal. Keep both links private.`,
	Example: `  nullify auth login
  nullify auth login --host app.acme.nullify.ai
  nullify auth login --host https://nullify.example.com/api
  nullify auth login --no-browser --org acme`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		sanitizedHost, err := resolveLoginHost()
		if err != nil {
			return err
		}

		name := orgFlag
		if installation, _ := cmd.Flags().GetString("installation"); name == "" {
			name = installation
		}

		return signIn(cmd, sanitizedHost, name)
	},
}

func firstLoginHost(cmd *cobra.Command) (string, error) {
	target, err := resolveHostE(cmd.Context())
	if errors.Is(err, errNoHost) {
		fmt.Fprintln(cmd.OutOrStdout(), "Welcome to Nullify! Sign in to start using the CLI.")
		return wizard.PromptHost(cmd.InOrStdin(), cmd.OutOrStdout())
	}
	if err != nil {
		return "", err
	}

	creds, err := auth.LoadCredentials()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read stored credentials: %w", err)
	}
	if len(creds) != 0 {
		return "", nil
	}

	fmt.Fprintf(cmd.OutOrStdout(), "Press Enter to sign in to %s (Ctrl+C to cancel): ", loginAddress(target))
	answer, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("confirm sign-in: %w", err)
	}
	if strings.TrimSpace(answer) != "" {
		return "", fmt.Errorf("sign-in cancelled. Use 'nullify auth login --host <address>' to choose another host")
	}
	return target, nil
}

func loginAddress(target string) string {
	if instance.IsSelfHosted(target) {
		return instance.BaseURL(target)
	}
	return instance.DashboardURL(target)
}

func signIn(cmd *cobra.Command, target, name string) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := auth.LoginWith(ctx, target, installationPicker(name), loginOptions(cmd)); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	if err := rememberCABundle(target); err != nil {
		return fmt.Errorf("signed in, but %w", err)
	}
	if usesMachineToken() {
		fmt.Println("A token overrides this login. Unset NULLIFY_TOKEN and omit token flags to use your browser login.")
	} else {
		ensureUserTypeInteractive(ctx, cmd.InOrStdin(), cmd.OutOrStdout())
	}
	fmt.Println("Run 'nullify auth status' to check your organization or 'nullify' to open chat.")
	return nil
}

// loginOptions returns how the login reaches the browser. Without --no-browser, a session over SSH or on Linux with
// no display prints the sign-in address and does not open a browser.
func loginOptions(cmd *cobra.Command) auth.LoginOptions {
	opts := auth.LoginOptions{}
	if s := managedSettings; s.Present() {
		opts.PreserveHost = s.Host != "" || (s.Defaults.Host != "" && host == "" && os.Getenv("NULLIFY_HOST") == "")
		opts.PreserveOrg = s.Org != ""
	}
	if stdinIsTTY() {
		opts.In = os.Stdin
	}
	opts.NoBrowser, _ = cmd.Flags().GetBool("no-browser")
	if !cmd.Flags().Changed("no-browser") && auth.RemoteSession(os.Getenv, runtime.GOOS) {
		opts.NoBrowser = true
		fmt.Println("This looks like a remote session, so no browser opens here. Use 'nullify auth login --no-browser=false' to open one locally.")
	}
	return opts
}

// resolveLoginHost returns the --host flag, else NULLIFY_HOST, else the
// configured host, else the router host: the order every other command uses.
func resolveLoginHost() (string, error) {
	target, err := resolveHostE(context.Background())
	if errors.Is(err, errNoHost) {
		return auth.RouterHost, nil
	}
	return target, err
}

func installationPicker(name string) auth.InstallationPicker {
	return auth.InstallationPicker{
		Name:        name,
		Interactive: stdinIsTTY(),
		In:          os.Stdin,
		Out:         os.Stdout,
	}
}

var logoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Log out of Nullify",
	Long: "Clear stored credentials for the current or specified host. On an instance that signs in through the " +
		"Nullify router, this removes the router login, which every instance signed in through it shares. On a self-hosted " +
		"installation, it removes the login of one organization: the one of --org, else your default.",
	RunE: func(cmd *cobra.Command, args []string) error {
		logoutHost, err := resolveHostForAuth()
		if err != nil {
			return err
		}

		if instance.IsSelfHosted(logoutHost) {
			return logoutInstallOrg(cmd.Context(), logoutHost)
		}

		authHost, err := auth.AuthHostFor(logoutHost)
		if err != nil {
			return fmt.Errorf("logout failed: %w", err)
		}
		// The local credentials go whatever the server says: a logout that
		// left them behind because the network was down would be worse.
		if err := auth.RevokeLogin(cmd.Context(), logoutHost); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: could not revoke the login at %s, so its refresh token stays valid until it expires: %v\n", authHost, err)
		}
		if err := auth.Logout(logoutHost); err != nil {
			return fmt.Errorf("logout failed: %w", err)
		}

		fmt.Printf("Logged out from %s\n", logoutHost)
		if auth.CredentialKey(authHost) != auth.CredentialKey(logoutHost) {
			fmt.Printf("This removed the %s login, which other tenants signed in through it share.\n", authHost)
		}
		return nil
	},
}

// logoutInstallOrg removes the login of one organization of an install, and says which logins stay.
func logoutInstallOrg(ctx context.Context, installHost string) error {
	if orgFlag != "" {
		org, ok, err := auth.StoredOrg(installHost, orgFlag)
		if err != nil {
			return fmt.Errorf("logout failed: %w", err)
		}
		if !ok {
			return usageError("you are not signed in to %q on %s", orgFlag, installHost)
		}
		if err := auth.UseTenant(installHost, org.Tenant); err != nil {
			return err
		}
	}
	tenant, err := auth.SelectedTenant(installHost)
	if err != nil {
		return fmt.Errorf("logout failed: %w", err)
	}
	orgs, err := auth.StoredOrgs(installHost)
	if err != nil {
		return fmt.Errorf("logout failed: %w", err)
	}

	if err := auth.RevokeLogin(ctx, installHost); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not revoke the login at %s, so its refresh token stays valid until it expires: %v\n", installHost, err)
	}
	if err := auth.Logout(installHost); err != nil {
		return fmt.Errorf("logout failed: %w", err)
	}

	left := installHost
	var kept []string
	for _, org := range orgs {
		if org.Tenant == tenant {
			left = org.Name + " on " + installHost
		} else {
			kept = append(kept, org.Name)
		}
	}
	fmt.Printf("Logged out from %s\n", left)
	if len(kept) > 0 {
		fmt.Printf("You are still signed in to %s. Choose one with 'nullify org use <name>'.\n", strings.Join(kept, ", "))
	}
	return nil
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show authentication status",
	Long:  "Display the current authentication state including host, auth host, data host, organization, and token expiry.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		if usesMachineToken() {
			statusHost, err := resolveHostE(ctx)
			if err != nil {
				if !errors.Is(err, errNoHost) {
					return err
				}
				fmt.Println("No host configured. Pass --host or set NULLIFY_HOST.")
				return nil
			}
			fmt.Printf("Host: %s\n", statusHost)
			fmt.Println("Auth: API token")
			if _, _, ok, err := auth.LookupCredentials(statusHost); err == nil && ok {
				fmt.Println("Note: the API token (--nullify-token or NULLIFY_TOKEN) overrides your 'nullify auth login' session")
			}
			fmt.Printf("Org: %s\n", describeOrg(ctx, statusHost))
			return nil
		}

		statusHost, err := resolveHostE(ctx)
		if err != nil {
			if !errors.Is(err, errNoHost) {
				return err
			}
			fmt.Println("No host configured. Run 'nullify auth login'")
			return nil
		}

		fmt.Printf("Host: %s\n", statusHost)
		if err := useInstallLogin(statusHost); err != nil {
			return fmt.Errorf("read stored login: %w", err)
		}

		hostCreds, authHost, ok, err := auth.LookupCredentials(statusHost)
		if authHost != "" {
			fmt.Printf("Auth host: %s\n", authHost)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read stored login: %w", err)
		}
		if !ok || hostCreds.AccessToken == "" {
			fmt.Println("Status: not authenticated")
			fmt.Printf("Run 'nullify auth login --host %s' to sign in.\n", loginAddress(statusHost))
			return nil
		}

		if auth.IsRouterHost(statusHost) {
			printInstallation(hostCreds)
		}

		if hostCreds.ExpiresAt > 0 {
			expiresAt := time.Unix(hostCreds.ExpiresAt, 0)
			if time.Now().After(expiresAt) {
				if hostCreds.RefreshToken == "" {
					fmt.Printf("Status: token expired. Run 'nullify auth login --host %s' to sign in again.\n", loginAddress(statusHost))
					return nil
				}
				fmt.Println("Status: token expired (refresh available)")
			} else {
				fmt.Printf("Status: authenticated (expires %s)\n", expiresAt.Format(time.RFC3339))
			}
		} else {
			fmt.Println("Status: authenticated")
		}
		if id := os.Getenv("NULLIFY_GITHUB_OWNER_ID"); id != "" {
			fmt.Printf("Note: NULLIFY_GITHUB_OWNER_ID=%s chooses the organization\n", id)
		}
		fmt.Printf("Org: %s\n", describeOrg(ctx, statusHost))
		return nil
	},
}

func printInstallation(hostCreds auth.HostCredentials) {
	if hostCreds.DataHost == "" {
		fmt.Println("Data host: none selected - run 'nullify auth login'")
		return
	}
	fmt.Printf("Data host: %s (%s)\n", hostCreds.DataHost, hostCreds.Installation)
}

var tokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Print access token to stdout",
	Long:  "Print the current access token. Useful for piping to other tools.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		hostForToken, err := resolveHostForAuth()
		if err != nil {
			return err
		}

		if err := useInstallLogin(hostForToken); err != nil {
			return err
		}
		token, err := auth.GetValidToken(ctx, hostForToken)
		if err != nil {
			return err
		}

		fmt.Println(token)
		return nil
	},
}

var switchCmd = &cobra.Command{
	Use:   "switch",
	Short: "Switch between configured hosts",
	Long:  "Switch the default host when multiple Nullify instances are configured. To choose an organization, use 'nullify org use'.",
	RunE: func(cmd *cobra.Command, args []string) error {
		switchHost, _ := cmd.Flags().GetString("host")
		if switchHost == "" && host != "" {
			switchHost = host
		}

		if installation, _ := cmd.Flags().GetString("installation"); installation != "" {
			if _, err := managedSettings.PinOrg(installation); err != nil {
				return withExitCode(ExitUsageError, err)
			}
			router, err := switchRouter(switchHost)
			if err != nil {
				return err
			}
			org, err := auth.SwitchInstallation(cmd.Context(), router, installation)
			if err != nil {
				return fmt.Errorf("switch installation failed: %w", err)
			}
			fmt.Printf("Using %s on %s\n", org, org.DataHost())
			return nil
		}

		if switchHost == "" || (managedSettings.Present() && managedSettings.Host != "" && !cmd.Flags().Changed("host")) {
			listConfiguredHosts()
			return nil
		}

		sanitizedHost, err := lib.SanitizeNullifyHost(switchHost)
		if err != nil {
			return fmt.Errorf("invalid host %q, %s: %w", switchHost, hostFormats, err)
		}

		if err := auth.SelectHost(sanitizedHost); err != nil {
			return fmt.Errorf("failed to save config: %w", err)
		}
		if err := rememberCABundle(sanitizedHost); err != nil {
			return err
		}

		fmt.Printf("Switched to %s\n", sanitizedHost)
		return nil
	},
}

// switchRouter is the router 'auth switch --installation' selects on: the
// one named, else the configured host's, else the production router.
func switchRouter(named string) (auth.Router, error) {
	if named != "" {
		router, ok := auth.RouterFor(named)
		if !ok {
			return auth.Router{}, fmt.Errorf("--installation applies to a Nullify router host; use 'nullify org use' for %s", named)
		}
		return router, nil
	}
	if cfg, err := auth.LoadConfig(); err == nil {
		if router, ok := auth.RouterFor(cfg.Host); ok {
			return router, nil
		}
		if authHost, err := auth.AuthHostFor(cfg.Host); err == nil {
			if router, ok := auth.RouterFor(authHost); ok {
				return router, nil
			}
		}
	}
	router, _ := auth.RouterFor(auth.RouterHost)
	return router, nil
}

func listConfiguredHosts() {
	known, err := auth.KnownHosts()
	if err != nil || len(known) == 0 {
		fmt.Println("No configured hosts. Run 'nullify auth login'")
		return
	}
	creds, _ := auth.LoadCredentials()

	current := ""
	if cfg, err := auth.LoadConfig(); err == nil && cfg.Host != "" {
		current, _ = lib.SanitizeNullifyHost(cfg.Host)
	}
	fmt.Println("Configured hosts:")
	for _, h := range known {
		marker := "  "
		if current != "" && auth.CredentialKey(current) == h {
			marker = "* "
		}
		fmt.Printf("%s%s%s\n", marker, h, installationLabel(creds[h]))
	}
	fmt.Println("\nUse 'nullify auth switch --host <host>' to switch hosts, or 'nullify org use <name>' to choose an organization.")
}

func installationLabel(hostCreds auth.HostCredentials) string {
	if hostCreds.DataHost == "" {
		return ""
	}
	return fmt.Sprintf(" (installation %s, %s)", hostCreds.Installation, hostCreds.DataHost)
}

var configShowCmd = &cobra.Command{
	Use:   "config",
	Short: "Show current configuration",
	Long:  "Display the effective host, how it authenticates (login and its auth host, or API token), and the organization commands run as, as JSON.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		configHost, err := resolveHostE(ctx)
		if err != nil {
			if !errors.Is(err, errNoHost) {
				return err
			}
			fmt.Fprintf(os.Stderr, "No config found. Run 'nullify init' to set up.\n")
			return nil
		}

		shown := map[string]any{"host": configHost}
		if usesMachineToken() {
			shown["auth"] = "api_token"
		} else {
			shown["auth"] = "login"
			if hosts, err := commandHostsFor(ctx, configHost); err == nil {
				shown["auth_host"] = hosts.AuthHost
				shown["data_host"] = hosts.DataHost
			}
		}
		shown["org"] = describeOrg(ctx, configHost)

		data, _ := json.MarshalIndent(shown, "", "  ")
		fmt.Println(string(data))
		return nil
	},
}

// describeOrg says which org commands on host run as right now, where, and
// why, without prompting.
func describeOrg(ctx context.Context, host string) string {
	hosts, err := commandHostsFor(ctx, host)
	if err != nil {
		return "unknown: " + err.Error()
	}
	token, err := lib.GetNullifyToken(ctx, hosts.AuthHost, nullifyToken, githubToken)
	if err != nil {
		return "unknown (not authenticated)"
	}
	in := orgInputsFor(hosts.DataHost, orgFlag, "--org")
	in.AnyHost = hosts.OnRouter
	scope, err := resolveOrgScope(ctx, hosts.DataHost, token, in, false)
	switch {
	case err != nil:
		return "not chosen: " + err.Error()
	case scope.Org != nil:
		return fmt.Sprintf("%s on %s (%s)", scope.Org, scope.Org.DataHost(), scope.Reason)
	case scope.Query["githubOwnerId"] != "":
		return "githubOwnerId " + scope.Query["githubOwnerId"] + " (NULLIFY_GITHUB_OWNER_ID)"
	default:
		return "the API token's own (the server derives it)"
	}
}

func init() {
	rootCmd.AddCommand(authCmd)
	authCmd.AddCommand(loginCmd)
	authCmd.AddCommand(logoutCmd)
	authCmd.AddCommand(statusCmd)
	authCmd.AddCommand(tokenCmd)
	authCmd.AddCommand(switchCmd)
	authCmd.AddCommand(configShowCmd)

	loginCmd.Flags().String("installation", "", "Same as --org")
	loginCmd.Flags().Bool("no-browser", false, "Print the sign-in address instead of opening a browser, for example over SSH (default: on over SSH or with no display)")
	switchCmd.Flags().String("installation", "", "Same as 'nullify org use <name>'")
	_ = loginCmd.Flags().MarkHidden("installation")
	_ = switchCmd.Flags().MarkHidden("installation")
}

// resolveHostForAuth returns the --host flag, else NULLIFY_HOST, else the
// configured host. An invalid host is an error, never a reason to use another
// one: logout would clear a login the user did not name.
func resolveHostForAuth() (string, error) {
	if host != "" {
		sanitized, err := lib.SanitizeNullifyHost(host)
		if err != nil {
			return "", fmt.Errorf("invalid host %q", host)
		}
		return sanitized, nil
	}

	if envHost := os.Getenv("NULLIFY_HOST"); envHost != "" {
		sanitized, err := lib.SanitizeNullifyHost(envHost)
		if err != nil {
			return "", fmt.Errorf("invalid NULLIFY_HOST %q", envHost)
		}
		return sanitized, nil
	}

	cfg, err := auth.LoadConfig()
	if err == nil && cfg.Host != "" {
		sanitized, sErr := lib.SanitizeNullifyHost(cfg.Host)
		if sErr == nil {
			return sanitized, nil
		}
	}

	if errors.Is(err, os.ErrNotExist) || err == nil && cfg.Host == "" {
		if managedSettings.Present() && managedSettings.Defaults.Host != "" {
			return lib.SanitizeNullifyHost(managedSettings.Defaults.Host)
		}
	}
	return "", fmt.Errorf("no host configured. Use --host, set NULLIFY_HOST or run 'nullify auth login'")
}
