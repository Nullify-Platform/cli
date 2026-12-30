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
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

func init() {
	group := &cobra.Command{Use: "firewall", Short: "Set up and check the Developer firewall for Git and package managers"}
	setupCmd := &cobra.Command{
		Use:     "setup",
		Aliases: []string{"install"},
		Short:   "Install launchers and add them to your shell PATH",
		RunE:    changeFirewall,
	}
	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove user launchers and the selected shell's PATH entry",
		RunE:  changeFirewall,
	}
	doctorCmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check Git and package manager routing and workspace policies",
		RunE:  runFirewallDoctor,
	}
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show a concise overview of shims, Git hooks, and active firewall policies",
		RunE:  runFirewallStatus,
	}
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Run a canary dry-run verifying shims, hooks, secret detection, and policy connectivity",
		RunE:  runFirewallTest,
	}

	for _, sub := range []*cobra.Command{setupCmd, uninstallCmd, doctorCmd, statusCmd, testCmd} {
		sub.Args = cobra.NoArgs
		sub.Flags().String("shell", "", "Shell profile to use (bash, zsh, sh, fish or pwsh). Defaults to your login shell")
		if sub == setupCmd || sub == uninstallCmd {
			sub.Flags().Bool("yes", false, "Apply the displayed changes without prompting")
			sub.Flags().Bool("dry-run", false, "Show the plan without changing files")
		} else {
			sub.Flags().Bool("no-cache", false, "Bypass the local 60s firewall policy cache")
			sub.Flags().Bool("json", false, "Write the result as JSON (same as -o json)")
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
		return nil, errors.New("cannot verify the Git launcher. Run 'nullify firewall doctor' from your usual shell")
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
	if err != nil || !localfirewall.IsShim(localfirewall.InvokedBinDir(home, argv[0]), self, argv[0]) {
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
	enable := cmd.Name() == "setup" || cmd.Name() == "install"
	if enable && managedSettings.Present() {
		return errors.New("this device has managed settings. Run 'nullify doctor --managed' or ask IT about firewall deployment")
	}
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	return f.change(cmd, enable)
}

func (f userFirewall) allProfiles() []string {
	return append([]string{f.profile}, localfirewall.CompanionProfiles(f.profile)...)
}

func (f userFirewall) change(cmd *cobra.Command, enable bool) error {
	profiles := f.allProfiles()
	activeState := make([]bool, len(profiles))
	for i, p := range profiles {
		active, err := localfirewall.ProfileActive(p, f.bin)
		if err != nil {
			return err
		}
		activeState[i] = active
	}
	out := cmd.ErrOrStderr()
	var tools []string
	if enable {
		var err error
		tools, err = f.tools()
		if err != nil {
			return err
		}
		if len(tools) == 0 {
			return errors.New("install Git or a supported package manager on PATH, then retry")
		}
		fmt.Fprintf(out, "Route %s through %s.\nPrepend %s to PATH in %s.\n", strings.Join(tools, ", "), f.self, f.bin, strings.Join(profiles, " and "))
		fmt.Fprintln(out, "Pushes and recognized installs require your workspace policy. Unverifiable installs, including unsupported ecosystems, can be blocked.")
		fmt.Fprintln(out, "Only processes using this PATH are covered. Shell aliases, absolute paths and separate tool environments can skip these checks.")
	} else {
		if err := localfirewall.CheckRemoval(f.bin, f.self); err != nil {
			return err
		}
		fmt.Fprintf(out, "Remove Nullify launchers in %s and the PATH entry in %s.\n", f.bin, strings.Join(profiles, " and "))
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
		for _, p := range profiles {
			if err := localfirewall.SetProfile(p, f.bin, false); err != nil {
				return err
			}
		}
		if err := localfirewall.Remove(f.bin, f.self); err != nil {
			return err
		}
		fmt.Fprintln(out, "Removed user firewall launchers. Open a new shell to refresh PATH.")
		return nil
	}
	var updated []string
	rollbackProfiles := func() error {
		var errs []error
		for _, p := range updated {
			errs = append(errs, localfirewall.SetProfile(p, f.bin, false))
		}
		return errors.Join(errs...)
	}
	for i, p := range profiles {
		if !activeState[i] {
			if err := localfirewall.SetProfile(p, f.bin, true); err != nil {
				return errors.Join(err, rollbackProfiles())
			}
			updated = append(updated, p)
		}
	}
	if err := localfirewall.Install(f.bin, f.self, tools); err != nil {
		return errors.Join(err, rollbackProfiles())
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
	profiles := f.allProfiles()
	var inactive, errs []string
	for _, p := range profiles {
		active, err := localfirewall.ProfileActive(p, f.bin)
		switch {
		case err != nil:
			errs = append(errs, p+": "+err.Error())
		case !active:
			inactive = append(inactive, p)
		}
	}
	profile := routingCheck{"Shell profile", len(errs) == 0 && len(inactive) == 0, strings.Join(profiles, ", ")}
	if len(errs) > 0 {
		profile.Detail = strings.Join(errs, "; ")
	} else if len(inactive) > 0 {
		profile.Detail = "Run 'nullify firewall setup' for " + strings.Join(inactive, " and ")
	}
	return append([]routingCheck{profile}, f.toolChecks()...)
}

func (f userFirewall) toolChecks() []routingCheck {
	var checks []routingCheck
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

const packagePolicyDisabled = "Package checks are off. Ask your administrator to verify plan access and enable Developer firewall packages in Coverage & controls."

func firewallPolicies(ctx context.Context) []routingCheck {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	auth, err := resolveCommandAuth(ctx)
	if err != nil || usesMachineToken() {
		return []routingCheck{{"Authentication", false, "Run 'nullify auth login' and use personal sign-in without an API token"}}
	}
	git := routingCheck{"Git policy", false, "Cannot read the workspace policy. Check your access and server version"}
	packages := routingCheck{"Package policy", true, "The workspace package policy answered a preflight check"}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		policy, pErr := gitfirewall.FetchPolicyCached(ctx, auth.APIClient())
		if pErr != nil {
			git.Detail = chat.SafeLine(pErr.Error())
		} else {
			hardBlock, blockOverride, warnCount, auditCount, offCount := policy.RuleBreakdown()
			git.OK = hardBlock+blockOverride > 0
			git.Detail = fmt.Sprintf(
				"Revision %d (block=%d, block_with_override=%d, warn=%d, audit=%d, off=%d; codeVulns=%s; overrideNotify=%t)",
				policy.Revision, hardBlock, blockOverride, warnCount, auditCount, offCount,
				policy.CodeVulns.Effective(), policy.OverrideNotifySecurity,
			)
			if policy.VulnMinSeverity != "" {
				git.Detail += fmt.Sprintf("; vulnMinSeverity=%s", policy.VulnMinSeverity)
			}
			if !git.OK {
				git.Detail += ". Review the configured Git rules in Developer firewall (/developer-firewall?tab=git)"
			}
		}
	}()
	go func() {
		defer wg.Done()
		if pErr := newPackageChecker(ctx, io.Discard, 0).Probe(ctx); pErr != nil {
			packages.OK = false
			packages.Detail = pkgpolicy.PackagePolicyProblem(pErr)
		} else if c, clientErr := orgAPIClient(ctx, auth, auth.QueryParams); clientErr == nil {
			if settings, sErr := pkgpolicy.FetchPolicySettingsCached(ctx, c); sErr == nil {
				packages.Detail = fmt.Sprintf(
					"Active tier=%s, overrideNotify=%t",
					settings.EnforcementTier, settings.OverrideNotifySecurity,
				)
				if settings.VulnBlockSeverity != "" {
					packages.Detail += fmt.Sprintf(", vulnBlockSeverity=%s", settings.VulnBlockSeverity)
				}
			} else if errors.Is(sErr, pkgpolicy.ErrNoPolicy) || errors.Is(sErr, pkgpolicy.ErrNoFirewall) {
				packages.OK = false
				packages.Detail = pkgpolicy.PackagePolicyProblem(sErr)
			}
		}
	}()
	wg.Wait()
	return []routingCheck{git, packages}
}

func firewallContext(cmd *cobra.Command) context.Context {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if cmd != nil && cmd.Flags().Lookup("no-cache") != nil {
		if v, _ := cmd.Flags().GetBool("no-cache"); v {
			ctx = gitfirewall.WithNoCache(ctx)
			ctx = pkgpolicy.WithNoCache(ctx)
		}
	}
	return ctx
}

func runFirewallDoctor(cmd *cobra.Command, _ []string) error {
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	ctx := firewallContext(cmd)
	checks := append(f.checks(), firewallCoverageChecks(ctx, f)...)
	checks = append(checks, firewallPolicies(ctx)...)
	return writeFirewallChecks(cmd, checks)
}

type firewallStatusOutput struct {
	BinDir            string                 `json:"binDir"`
	ShellProfile      string                 `json:"shellProfile"`
	ProfileActive     bool                   `json:"profileActive"`
	CompanionProfiles map[string]bool        `json:"companionProfiles,omitempty"`
	ShimmedTools      []string               `json:"shimmedTools"`
	MissingShims      []string               `json:"missingShims,omitempty"`
	GitHooks          map[string]string      `json:"gitHooks,omitempty"`
	GitPolicy         *firewallGitStatus     `json:"gitPolicy,omitempty"`
	PackagePolicy     *firewallPackageStatus `json:"packagePolicy,omitempty"`
	Managed           bool                   `json:"managed"`
}

type firewallGitStatus struct {
	Disabled               bool   `json:"disabled,omitempty"`
	Available              bool   `json:"available"`
	Revision               int64  `json:"revision,omitempty"`
	BlockRules             int    `json:"blockRules"`
	BlockWithOverrideRules int    `json:"blockWithOverrideRules"`
	WarnRules              int    `json:"warnRules"`
	AuditRules             int    `json:"auditRules"`
	OffRules               int    `json:"offRules"`
	CodeVulns              string `json:"codeVulns,omitempty"`
	OverrideNotify         bool   `json:"overrideNotify"`
	Detail                 string `json:"detail,omitempty"`
}

type firewallPackageStatus struct {
	Disabled             bool   `json:"disabled,omitempty"`
	Available            bool   `json:"available"`
	EnforcementTier      string `json:"enforcementTier,omitempty"`
	AllowLicenseOverride bool   `json:"allowLicenseOverride"`
	OverrideNotify       bool   `json:"overrideNotify"`
	VulnBlockSeverity    string `json:"vulnBlockSeverity,omitempty"`
	Detail               string `json:"detail,omitempty"`
}

func (s *firewallGitStatus) setProblem(err error) {
	*s = firewallGitStatus{Disabled: errors.Is(err, gitfirewall.ErrPlanDisabled), Detail: err.Error()}
}

func (s *firewallPackageStatus) setProblem(err error) {
	*s = firewallPackageStatus{Disabled: errors.Is(err, pkgpolicy.ErrNoPolicy), Detail: pkgpolicy.PackagePolicyProblem(err)}
}

func runFirewallStatus(cmd *cobra.Command, _ []string) error {
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	jsonFlag, _ := cmd.Flags().GetBool("json")
	asJSON, err := wantsPackagesJSON(cmd, jsonFlag)
	if err != nil {
		return err
	}
	ctx := firewallContext(cmd)
	status := collectFirewallStatus(ctx, f)
	return writeFirewallStatus(cmd.OutOrStdout(), status, asJSON)
}

func collectFirewallStatus(ctx context.Context, f userFirewall) firewallStatusOutput {
	active, _ := localfirewall.ProfileActive(f.profile, f.bin)
	companions := localfirewall.CompanionProfiles(f.profile)
	var companionStates map[string]bool
	if len(companions) > 0 {
		companionStates = make(map[string]bool, len(companions))
		for _, cp := range companions {
			cpActive, _ := localfirewall.ProfileActive(cp, f.bin)
			companionStates[cp] = cpActive
		}
	}
	out := firewallStatusOutput{
		BinDir:            f.bin,
		ShellProfile:      f.profile,
		ProfileActive:     active,
		CompanionProfiles: companionStates,
		ShimmedTools:      []string{},
		Managed:           managedSettings.Present(),
	}
	for _, check := range f.toolChecks() {
		if _, manager := packageManagers[check.Name]; !manager && check.Name != "git" {
			continue
		}
		if check.OK {
			out.ShimmedTools = append(out.ShimmedTools, check.Name)
		} else {
			out.MissingShims = append(out.MissingShims, check.Name)
		}
	}
	if dir, err := gitHooksDir(ctx); err == nil {
		out.GitHooks = map[string]string{
			"pre-commit": hookStatus(filepath.Join(dir, "pre-commit"), preCommitHook),
			"commit-msg": hookStatus(filepath.Join(dir, "commit-msg"), commitMsgHook),
			"pre-push":   hookStatus(filepath.Join(dir, "pre-push"), prePushHook),
		}
	}
	pCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	auth, err := resolveCommandAuth(pCtx)
	if err == nil && !usesMachineToken() {
		gitSt := &firewallGitStatus{}
		pkgSt := &firewallPackageStatus{}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if pol, pErr := gitfirewall.FetchPolicyCached(pCtx, auth.APIClient()); pErr == nil {
				hardBlock, blockOverride, warnCount, auditCount, offCount := pol.RuleBreakdown()
				gitSt.Available = true
				gitSt.Revision = pol.Revision
				gitSt.BlockRules = hardBlock
				gitSt.BlockWithOverrideRules = blockOverride
				gitSt.WarnRules = warnCount
				gitSt.AuditRules = auditCount
				gitSt.OffRules = offCount
				gitSt.CodeVulns = string(pol.CodeVulns.Effective())
				gitSt.OverrideNotify = pol.OverrideNotifySecurity
			} else {
				gitSt.setProblem(pErr)
			}
		}()
		go func() {
			defer wg.Done()
			if c, cErr := orgAPIClient(pCtx, auth, auth.QueryParams); cErr == nil {
				if settings, sErr := pkgpolicy.FetchPolicySettingsCached(pCtx, c); sErr == nil {
					pkgSt.Available = true
					pkgSt.EnforcementTier = string(settings.EnforcementTier)
					pkgSt.AllowLicenseOverride = settings.AllowLicenseOverride
					pkgSt.OverrideNotify = settings.OverrideNotifySecurity
					pkgSt.VulnBlockSeverity = settings.VulnBlockSeverity
				} else if errors.Is(sErr, pkgpolicy.ErrNoPolicy) {
					pkgSt.Detail = packagePolicyDisabled
				} else if errors.Is(sErr, pkgpolicy.ErrAccessRefused) {
					if err := newPackageChecker(pCtx, io.Discard, 0).Probe(pCtx); err != nil {
						pkgSt.setProblem(err)
					} else {
						pkgSt.Available = true
						pkgSt.Detail = "Package checks available. Policy settings require additional permissions."
					}
				} else {
					pkgSt.setProblem(sErr)
				}
			} else {
				pkgSt.setProblem(cErr)
			}
		}()
		wg.Wait()
		out.GitPolicy = gitSt
		out.PackagePolicy = pkgSt
	}
	return out
}

func writeFirewallStatus(out io.Writer, st firewallStatusOutput, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	profileState := "inactive"
	if st.ProfileActive {
		profileState = "active"
	}
	fmt.Fprintf(out, "Shell Profile:   %s (%s)\n", chat.SafeLine(st.ShellProfile), profileState)
	for _, cp := range slices.Sorted(maps.Keys(st.CompanionProfiles)) {
		cpState := "inactive"
		if st.CompanionProfiles[cp] {
			cpState = "active"
		}
		fmt.Fprintf(out, "Shell Companion: %s (%s)\n", chat.SafeLine(cp), cpState)
	}
	fmt.Fprintf(out, "Shim Directory:  %s\n", chat.SafeLine(st.BinDir))
	fmt.Fprintf(out, "Active Shims:    %d", len(st.ShimmedTools))
	if len(st.ShimmedTools) > 0 {
		fmt.Fprintf(out, " (%s)", strings.Join(st.ShimmedTools, ", "))
	}
	fmt.Fprintln(out)
	if len(st.MissingShims) > 0 {
		fmt.Fprintf(out, "Inactive Shims:  %s\n", strings.Join(st.MissingShims, ", "))
	}
	if len(st.GitHooks) > 0 {
		fmt.Fprintf(out, "Git Hooks:       pre-commit=%s, commit-msg=%s, pre-push=%s\n",
			st.GitHooks["pre-commit"], st.GitHooks["commit-msg"], st.GitHooks["pre-push"])
	} else {
		fmt.Fprintln(out, "Git Hooks:       (not in a Git repository)")
	}
	if slices.Contains(st.MissingShims, "git") &&
		strings.HasPrefix(st.GitHooks["pre-commit"], "not installed") &&
		strings.HasPrefix(st.GitHooks["commit-msg"], "not installed") &&
		strings.HasPrefix(st.GitHooks["pre-push"], "not installed") {
		fmt.Fprintln(out, "Warning: No active Nullify Git shim or repository hooks detected. Git commits and pushes may go unchecked.")
	}
	if st.GitPolicy != nil && st.GitPolicy.Available {
		fmt.Fprintf(out, "Git Policy:      rev %d (block=%d, block_with_override=%d, warn=%d, audit=%d, off=%d, codeVulns=%s, overrideNotify=%t)\n",
			st.GitPolicy.Revision, st.GitPolicy.BlockRules, st.GitPolicy.BlockWithOverrideRules,
			st.GitPolicy.WarnRules, st.GitPolicy.AuditRules, st.GitPolicy.OffRules,
			st.GitPolicy.CodeVulns, st.GitPolicy.OverrideNotify)
	} else if st.GitPolicy != nil && st.GitPolicy.Disabled {
		fmt.Fprintf(out, "Git Policy:      %s\n", chat.SafeLine(st.GitPolicy.Detail))
	} else if st.GitPolicy != nil {
		fmt.Fprintf(out, "Git Policy:      unavailable (%s)\n", chat.SafeLine(st.GitPolicy.Detail))
	} else {
		fmt.Fprintln(out, "Git Policy:      Run 'nullify auth login' with your personal account to check Git rules.")
	}
	if st.PackagePolicy != nil && (st.PackagePolicy.Available || st.PackagePolicy.Disabled) && st.PackagePolicy.Detail != "" {
		fmt.Fprintf(out, "Package Policy:  %s\n", chat.SafeLine(st.PackagePolicy.Detail))
	} else if st.PackagePolicy != nil && st.PackagePolicy.Available {
		fmt.Fprintf(out, "Package Policy:  tier=%s, overrideNotify=%t", st.PackagePolicy.EnforcementTier, st.PackagePolicy.OverrideNotify)
		if st.PackagePolicy.VulnBlockSeverity != "" {
			fmt.Fprintf(out, ", vulnBlockSeverity=%s", st.PackagePolicy.VulnBlockSeverity)
		}
		fmt.Fprintln(out)
	} else if st.PackagePolicy != nil {
		fmt.Fprintf(out, "Package Policy:  unavailable (%s)\n", chat.SafeLine(st.PackagePolicy.Detail))
	} else {
		fmt.Fprintln(out, "Package Policy:  Run 'nullify auth login' with your personal account to check package rules.")
	}
	return nil
}

func runFirewallTest(cmd *cobra.Command, _ []string) error {
	f, err := currentFirewall(cmd)
	if err != nil {
		return err
	}
	ctx := firewallContext(cmd)
	checks := runFirewallCanaryChecks(ctx, f)
	return writeFirewallChecks(cmd, checks)
}

func runFirewallCanaryChecks(ctx context.Context, f userFirewall) []routingCheck {
	var checks []routingCheck

	for _, check := range f.toolChecks() {
		if check.Name == "git" {
			check.Name = "Shims"
			check.Detail = "Git: " + check.Detail
		}
		checks = append(checks, check)
	}

	hookCheck := routingCheck{Name: "Git hooks", OK: true, Detail: "Outside a Git repository. Run this check in a repository to verify hooks"}
	states, inRepo, err := gitHookStates(ctx, []string{"pre-commit", "commit-msg", "pre-push"})
	if err != nil {
		hookCheck.OK = false
		hookCheck.Detail = err.Error()
	} else if inRepo {
		hookCheck.Detail = fmt.Sprintf("pre-commit=%s, commit-msg=%s, pre-push=%s", states["pre-commit"], states["commit-msg"], states["pre-push"])
		if managedSettings.Present() {
			for _, name := range managedSettings.RequiredGuardrails.GitHooks {
				if states[name] != "installed" {
					hookCheck.OK = false
					hookCheck.Detail += ". Run 'nullify doctor --managed' to check required hooks"
					break
				}
			}
		}
	}
	checks = append(checks, hookCheck)

	// Offline secret detection canary dry-run (no network, no files modified).
	secretCanary := routingCheck{Name: "Secret canary", OK: false, Detail: "Offline secret detector did not trigger on synthetic private key canary"}
	canaryPEM := []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA000000000000000000000000000000000000000000000000\n-----END RSA PRIVATE KEY-----\n")
	if findings, sErr := gitfirewall.SecretCheck("canary/dry-run", nil)(ctx, []gitfirewall.Change{
		{Commit: "000000000000", Path: "canary_key.pem", NewOID: "canary", After: canaryPEM},
	}); sErr == nil && len(findings) > 0 {
		secretCanary.OK = true
		secretCanary.Detail = "Offline secret engine detected synthetic private key canary"
	} else if sErr != nil {
		secretCanary.Detail = sErr.Error()
	}
	checks = append(checks, secretCanary)

	// Offline code vulnerability scanner canary dry-run.
	sastCanary := routingCheck{Name: "Code vuln canary", OK: false, Detail: "Offline SAST scanner did not trigger on synthetic TLS canary"}
	vulns := gitfirewall.ScanCodeVulns([]gitfirewall.Change{
		{Path: "canary.go", NewOID: "canary", After: []byte("package canary\nvar _ = &tls.Config{InsecureSkipVerify: true}\n")},
	}, "")
	if len(vulns) > 0 {
		sastCanary.OK = true
		sastCanary.Detail = fmt.Sprintf("Offline SAST engine detected %s (%s)", vulns[0].RuleID, vulns[0].CWE)
	}
	checks = append(checks, sastCanary)

	// Policy connectivity (when authenticated).
	checks = append(checks, firewallPolicies(ctx)...)
	return checks
}

func writeFirewallChecks(cmd *cobra.Command, checks []routingCheck) error {
	const scope = "Checks the current PATH. Aliases, separate environments, direct downloads and server-side restrictions are outside this check."
	failed := 0
	for _, c := range checks {
		if !c.OK {
			failed++
		}
	}
	jsonFlag := false
	if cmd != nil && cmd.Flags().Lookup("json") != nil {
		jsonFlag, _ = cmd.Flags().GetBool("json")
	}
	asJSON, err := wantsPackagesJSON(cmd, jsonFlag)
	if err != nil {
		return err
	}
	if asJSON {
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
