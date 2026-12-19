package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

func init() {
	group := &cobra.Command{Use: "firewall", Short: "Route Git and package managers through Nullify for this user"}
	for _, sub := range []*cobra.Command{
		{Use: "setup", Short: "Install launchers and add them to your shell PATH", RunE: changeFirewall},
		{Use: "uninstall", Short: "Remove user launchers and the selected shell's PATH entry", RunE: changeFirewall},
		{Use: "doctor", Short: "Check Git and package manager routing and workspace policies", RunE: runFirewallDoctor},
	} {
		sub.Args = cobra.NoArgs
		sub.Flags().String("shell", "", "Shell profile to use (bash, zsh, sh, fish or pwsh). Defaults to your login shell")
		if sub.Name() != "doctor" {
			sub.Flags().Bool("yes", false, "Apply the displayed changes without prompting")
			sub.Flags().Bool("dry-run", false, "Show the plan without changing files")
		}
		group.AddCommand(sub)
	}
	rootCmd.AddCommand(group)
}

func firewallArgs(argv []string) ([]string, error) {
	if args, ok := userFirewallArgs(argv); ok {
		return args, nil
	}
	if args, ok := packageShimArgs(argv); ok {
		return args, nil
	}
	if len(argv) > 0 && firewallToolName(argv[0]) == "git" {
		return nil, errors.New("cannot verify the Git firewall launcher. Run 'nullify firewall doctor' from your usual shell")
	}
	return nil, nil
}

func firewallToolName(argv0 string) string {
	name := filepath.Base(argv0)
	if runtime.GOOS == "windows" {
		return strings.TrimSuffix(strings.ToLower(name), ".exe")
	}
	return name
}

func userFirewallArgs(argv []string) ([]string, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	name := firewallToolName(argv[0])
	if _, ok := packageManagers[name]; !ok && name != "git" {
		return nil, false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, false
	}
	self, err := os.Executable()
	if err != nil || !localfirewall.IsShim(localfirewall.BinDir(home), self, argv[0]) {
		return nil, false
	}
	if name == "git" {
		return append([]string{"git", "--"}, argv[1:]...), true
	}
	return append([]string{"packages", "run", "--", name}, argv[1:]...), true
}

func nativeFirewallPath(name string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return exec.LookPath(name)
	}
	return localfirewall.Native(localfirewall.BinDir(home), self, name)
}

type userFirewall struct {
	bin, profile, self string
}

func firewallLauncher(self, argv0 string) string {
	path, err := exec.LookPath(argv0)
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return self
	}
	if firewallToolName(path) != "nullify" {
		return self
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil || target != self {
		return self
	}
	return path
}

func currentFirewall(cmd *cobra.Command) (userFirewall, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return userFirewall{}, err
	}
	shell, _ := cmd.Flags().GetString("shell")
	profile, err := localfirewall.Profile(home, shell)
	if err != nil {
		return userFirewall{}, err
	}
	self, err := os.Executable()
	if err != nil {
		return userFirewall{}, err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return userFirewall{}, err
	}
	return userFirewall{bin: localfirewall.BinDir(home), profile: profile, self: firewallLauncher(self, os.Args[0])}, nil
}

func firewallTools() []string {
	return append([]string{"git"}, slices.Sorted(maps.Keys(packageManagers))...)
}

func (f userFirewall) tools() ([]string, error) {
	var tools []string
	for _, name := range firewallTools() {
		_, err := localfirewall.Native(f.bin, f.self, name)
		switch {
		case err == nil:
			tools = append(tools, name)
		case !errors.Is(err, exec.ErrNotFound):
			return nil, err
		}
	}
	return tools, nil
}

func changeFirewall(cmd *cobra.Command, _ []string) error {
	enable := cmd.Name() == "setup"
	if enable && managedSettings.Present() {
		return errors.New("this device has managed settings. Run 'nullify doctor --managed' or ask IT about firewall deployment")
	}
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	return f.change(cmd, enable)
}

func (f userFirewall) change(cmd *cobra.Command, enable bool) error {
	active, err := localfirewall.ProfileActive(f.profile, f.bin)
	if err != nil {
		return err
	}
	out := cmd.ErrOrStderr()
	var tools []string
	if enable {
		tools, err = f.tools()
		if err != nil {
			return err
		}
		if len(tools) == 0 {
			return errors.New("install Git or a supported package manager on PATH, then retry")
		}
		fmt.Fprintf(out, "Route %s through %s.\nPrepend %s to PATH in %s.\n", strings.Join(tools, ", "), f.self, f.bin, f.profile)
		fmt.Fprintln(out, "Pushes and recognized installs require your workspace policy. Unverifiable installs, including unsupported ecosystems, can be blocked.")
		fmt.Fprintln(out, "Only processes using this PATH are covered. Shell aliases, absolute paths and separate tool environments can skip these checks.")
	} else {
		if err := localfirewall.CheckRemoval(f.bin, f.self); err != nil {
			return err
		}
		fmt.Fprintf(out, "Remove Nullify launchers in %s and the PATH entry in %s.\n", f.bin, f.profile)
	}
	if dry, _ := cmd.Flags().GetBool("dry-run"); dry {
		return nil
	}
	if yes, _ := cmd.Flags().GetBool("yes"); !yes {
		ok, err := confirm(bufio.NewReader(cmd.InOrStdin()), out, "Continue? [y/N] ")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("cancelled without applying changes")
		}
	}
	if !enable {
		if err := localfirewall.SetProfile(f.profile, f.bin, false); err != nil {
			return err
		}
		if err := localfirewall.Remove(f.bin, f.self); err != nil {
			return err
		}
		fmt.Fprintln(out, "Removed user firewall launchers. Open a new shell to refresh PATH.")
		return nil
	}
	if !active {
		if err := localfirewall.SetProfile(f.profile, f.bin, true); err != nil {
			return err
		}
	}
	if err := localfirewall.Install(f.bin, f.self, tools); err != nil {
		if !active {
			return errors.Join(err, localfirewall.SetProfile(f.profile, f.bin, false))
		}
		return err
	}
	activation, err := localfirewall.Activation(f.profile, f.bin)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Open a new shell or run the following command in this shell.\n%s\n", activation)
	fmt.Fprintln(out, "Run 'nullify auth login' if needed, then 'nullify firewall doctor'. Rerun setup after installing new tools.")
	return nil
}

type routingCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func windowsScriptOnPath(name string) bool {
	path, err := exec.LookPath(name)
	return err == nil && !strings.EqualFold(filepath.Ext(path), ".exe")
}

func (f userFirewall) checks() []routingCheck {
	active, err := localfirewall.ProfileActive(f.profile, f.bin)
	profile := routingCheck{"Shell profile", err == nil && active, f.profile}
	if err != nil {
		profile.Detail = err.Error()
	} else if !active {
		profile.Detail = "Run 'nullify firewall setup' for " + f.profile
	}
	checks := []routingCheck{profile}
	tools, err := f.tools()
	if err != nil {
		return append(checks, routingCheck{"Tools", false, err.Error()})
	}
	managers := 0
	for _, name := range firewallTools() {
		if !slices.Contains(tools, name) {
			if localfirewall.LauncherPresent(f.bin, name) {
				checks = append(checks, routingCheck{name, false, "Launcher present without a native executable on PATH. Reinstall the tool or uninstall and rerun setup"})
			} else if runtime.GOOS == "windows" && windowsScriptOnPath(name) {
				checks = append(checks, routingCheck{name, false, "Install a native Windows .exe and rerun setup"})
			} else if name == "git" {
				checks = append(checks, routingCheck{"git", false, "Install native Git and rerun setup"})
			}
			continue
		}
		if name != "git" {
			managers++
		}
		check := routingCheck{name, true, "Nullify is first on PATH and a native executable is available"}
		if err := localfirewall.Check(f.bin, f.self, name); err != nil {
			check.OK = false
			check.Detail = err.Error() + ". Rerun setup and open a new shell"
		}
		checks = append(checks, check)
	}
	if managers == 0 {
		checks = append(checks, routingCheck{"Package managers", false, "No supported package manager found on PATH"})
	}
	return checks
}

func firewallCoverageChecks(ctx context.Context, f userFirewall) []routingCheck {
	var checks []routingCheck

	gitInterception := routingCheck{
		Name:   "Git interception",
		OK:     false,
		Detail: "Install and activate the git PATH shim ('nullify firewall setup') to intercept both git commit and git push",
	}
	if err := localfirewall.Check(f.bin, f.self, "git"); err == nil {
		detail := "PATH shim intercepts both git commit (--no-verify blocked) and git push"
		if dir, hookErr := gitHooksDir(ctx); hookErr == nil {
			hookStates := []string{
				"pre-commit=" + hookStatus(filepath.Join(dir, "pre-commit"), preCommitHook),
				"commit-msg=" + hookStatus(filepath.Join(dir, "commit-msg"), commitMsgHook),
				"pre-push=" + hookStatus(filepath.Join(dir, "pre-push"), prePushHook),
			}
			detail += "; repo hooks: " + strings.Join(hookStates, ", ")
		}
		gitInterception.OK = true
		gitInterception.Detail = detail
	}
	checks = append(checks, gitInterception)

	managedCheck := routingCheck{
		Name:   "Managed settings",
		OK:     true,
		Detail: "Not enrolled (user-managed firewall mode)",
	}
	if managedSettings.Present() {
		parts := []string{}
		if managedSettings.Host != "" && managedSettings.Org != "" {
			parts = append(parts, fmt.Sprintf("pinned %s/%s", managedSettings.Host, managedSettings.Org))
		}
		if len(managedSettings.RequiredGuardrails.GitHooks) > 0 {
			parts = append(parts, "gitHooks="+strings.Join(managedSettings.RequiredGuardrails.GitHooks, ","))
		}
		if managedSettings.RequiredGuardrails.PackageGateway != "" {
			parts = append(parts, "gateway="+managedSettings.RequiredGuardrails.PackageGateway)
		}
		if len(parts) == 0 {
			parts = append(parts, "present")
		}
		managedCheck.Detail = strings.Join(parts, "; ")
	}
	checks = append(checks, managedCheck)

	if gw := managedGateway(); gw != "" {
		gwCheck := routingCheck{
			Name:   "Package gateway",
			OK:     true,
			Detail: fmt.Sprintf("Gateway %s answered a live connectivity check", gw),
		}
		if err := pkgpolicy.CheckGateway(ctx, gw, pkgpolicy.EcosystemNPM); err != nil {
			gwCheck.OK = false
			gwCheck.Detail = fmt.Sprintf("Gateway %s connectivity failed: %s", gw, chat.SafeLine(err.Error()))
		}
		checks = append(checks, gwCheck)
	}

	return checks
}

func firewallPolicies(ctx context.Context) []routingCheck {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	auth, err := resolveCommandAuth(ctx)
	if err != nil || usesMachineToken() {
		return []routingCheck{{"Authentication", false, "Run 'nullify auth login' and use personal sign-in without an API token"}}
	}
	git := routingCheck{"Git policy", false, "Cannot read the workspace policy. Check your access and server version"}
	policy, err := gitfirewall.FetchPolicy(ctx, auth.APIClient())
	switch {
	case errors.Is(err, gitfirewall.ErrUnavailable):
		git.Detail = "The Git firewall is not available on this Nullify server yet"
	case err == nil:
		blocked, monitored := policy.RuleCounts()
		hardBlock, blockOverride, warnCount, auditCount, offCount := policy.RuleBreakdown()
		git.OK = blocked > 0 || monitored > 0
		git.Detail = fmt.Sprintf(
			"Revision %d (block=%d, block_with_override=%d, warn=%d, audit=%d, off=%d; codeVulns=%s; overrideNotify=%t)",
			policy.Revision, hardBlock, blockOverride, warnCount, auditCount, offCount,
			policy.CodeVulns.Effective(), policy.OverrideNotifySecurity,
		)
		if policy.VulnMinSeverity != "" {
			git.Detail += fmt.Sprintf("; vulnMinSeverity=%s", policy.VulnMinSeverity)
		}
		if blocked == 0 {
			git.OK = false
			git.Detail += ". Enable blocking or block_with_override in Git firewall settings"
		}
	}
	packages := routingCheck{"Package policy", true, "The workspace package policy answered a preflight check"}
	if err := newPackageChecker(ctx, io.Discard, 0).Probe(ctx); err != nil {
		packages.OK = false
		packages.Detail = "Cannot read the package policy. Check workspace access and connectivity"
		if errors.Is(err, pkgpolicy.ErrNoPolicy) {
			packages.Detail = "Enable a package policy in workspace settings"
		}
	} else if c, clientErr := orgAPIClient(ctx, auth, auth.QueryParams); clientErr == nil {
		if settings, sErr := pkgpolicy.FetchPolicySettings(ctx, c); sErr == nil {
			packages.Detail = fmt.Sprintf(
				"Active tier=%s, overrideNotify=%t",
				settings.EnforcementTier, settings.OverrideNotifySecurity,
			)
			if settings.VulnBlockSeverity != "" {
				packages.Detail += fmt.Sprintf(", vulnBlockSeverity=%s", settings.VulnBlockSeverity)
			}
		}
	}
	return []routingCheck{git, packages}
}

func runFirewallDoctor(cmd *cobra.Command, _ []string) error {
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	checks := append(f.checks(), firewallCoverageChecks(cmd.Context(), f)...)
	checks = append(checks, firewallPolicies(cmd.Context())...)
	return writeFirewallChecks(cmd, checks)
}

func writeFirewallChecks(cmd *cobra.Command, checks []routingCheck) error {
	const scope = "Checks the current PATH. Aliases, separate environments, direct downloads and server-side restrictions are outside this check."
	failed := 0
	for _, c := range checks {
		if !c.OK {
			failed++
		}
	}
	if outputFmt == "json" {
		if err := json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			Checks []routingCheck `json:"checks"`
			Scope  string         `json:"scope"`
		}{checks, scope}); err != nil {
			return err
		}
	} else {
		for _, c := range checks {
			state := "OK"
			if !c.OK {
				state = "FAIL"
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%-4s  %-18s %s\n", state, c.Name, chat.SafeLine(c.Detail))
		}
		fmt.Fprintln(cmd.OutOrStdout(), scope)
	}
	if failed > 0 {
		return withExitCode(1, fmt.Errorf("%d firewall checks failed", failed))
	}
	return nil
}
