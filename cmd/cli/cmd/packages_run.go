package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/toolchain"
	"github.com/spf13/cobra"
)

var packageManagers = map[string]pkgpolicy.Ecosystem{
	"npm": "npm", "npx": "npm", "pnpm": "npm", "pnpx": "npm", "yarn": "npm", "bun": "npm", "bunx": "npm",
	"pip": "pypi", "pip3": "pypi", "uv": "pypi", "uvx": "pypi", "pipx": "pypi", "poetry": "pypi", "pdm": "pypi", "pipenv": "pypi",
	"conda": "conda", "mamba": "conda", "micromamba": "conda", "pixi": "conda",
	"deno": "npm", "volta": "npm", "cargo": pkgpolicy.EcosystemCargo, "go": pkgpolicy.EcosystemGo,
	"gem": pkgpolicy.EcosystemGem, "bundle": pkgpolicy.EcosystemGem, "brew": pkgpolicy.EcosystemBrew,
}

var packagesRunCmd = &cobra.Command{
	Use:   "run -- <manager> [arguments...]",
	Short: "Check package policy before running the installed package manager",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		_, ok := packageManagers[args[0]]
		if !ok || cmd.ArgsLenAtDash() != 0 {
			return usageError("use packages run -- followed by a supported manager and its arguments")
		}
		required, _ := cmd.Flags().GetBool("managed")
		overrideReason, _ := cmd.Flags().GetString("override-reason")
		return runCheckedPackageWithOverride(cmd, args, required, overrideReason)
	},
}

func runCheckedPackage(cmd *cobra.Command, args []string, required bool) error {
	return runCheckedPackageWithOverride(cmd, args, required, "")
}

func runCheckedPackageWithOverride(cmd *cobra.Command, args []string, required bool, overrideReason string) error {
	eco := launchEcosystem(args[0])
	if err := validateManagedRun(managedSettings, args, required, os.Environ()); err != nil {
		return err
	}
	if overrideReason != "" {
		clean, err := pkgpolicy.ValidateOverrideReason(overrideReason)
		if err != nil {
			return usageError("%w", err)
		}
		overrideReason = clean
	}
	command, err := shellJoin(args)
	if err != nil {
		return usageError("invalid package manager arguments")
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	pkgs, install := pkgpolicy.InstallPackages(command, dir, false)
	if install {
		report := newPackageChecker(ctx, cmd.ErrOrStderr(), 0).CheckManager(ctx, pkgs, args[0])
		report.DenyUnchecked = true
		if err := enforcePackageRunReport(ctx, cmd.ErrOrStderr(), report, args, command, overrideReason); err != nil {
			return err
		}
	}
	if host := managedGateway(); host != "" && (!install || !slices.ContainsFunc(pkgs, func(p pkgpolicy.Package) bool { return p.Ecosystem == eco })) {
		if err := pkgpolicy.CheckManagerGateway(ctx, host, eco, args[0]); err != nil {
			return err
		}
	}
	return runNativeManager(ctx, args)
}

func resolvePackagePolicySettings(ctx context.Context) (pkgpolicy.PolicySettings, *api.Client) {
	defaults := pkgpolicy.PolicySettings{
		EnforcementTier:        "",
		OverrideNotifySecurity: true,
	}
	if managedGateway() != "" || managedHookState.loadErr != nil {
		return defaults, nil
	}
	signedIn, err := resolveCommandAuth(ctx)
	if err != nil {
		return defaults, nil
	}
	c, err := orgAPIClient(ctx, signedIn, signedIn.QueryParams)
	if err != nil {
		return defaults, nil
	}
	settings, err := pkgpolicy.FetchPolicySettings(ctx, c)
	if err != nil {
		return defaults, c
	}
	return settings, c
}

func enforcePackageRunReport(ctx context.Context, errOut io.Writer, report pkgpolicy.Report, args []string, command, overrideReason string) error {
	var settings pkgpolicy.PolicySettings
	var client *api.Client
	if report.Outcome() != pkgpolicy.OutcomeAllowed {
		settings, client = resolvePackagePolicySettings(ctx)
	}
	return evaluateAndEnforcePackageRun(ctx, errOut, report, settings, client, args, command, overrideReason)
}

func evaluateAndEnforcePackageRun(
	ctx context.Context,
	errOut io.Writer,
	report pkgpolicy.Report,
	settings pkgpolicy.PolicySettings,
	client *api.Client,
	args []string,
	command string,
	overrideReason string,
) error {
	eval := report.EvaluateTier(settings.EnforcementTier, settings.AllowLicenseOverride)
	if eval.Allow {
		if eval.Silent {
			return nil
		}
		for _, v := range eval.Warned {
			fmt.Fprintf(errOut, "Warning: %s\n", v.Line())
		}
		for _, v := range report.Verdicts {
			if v.Status == pkgpolicy.StatusAllowed && v.Reason != "" {
				fmt.Fprintln(errOut, v.Line())
			}
		}
		return nil
	}

	if overrideReason != "" {
		if !eval.Overridable {
			fmt.Fprint(errOut, report.Text())
			return withExitCode(ExitFindings, errors.New("this package block cannot be overridden (hard block or non-overridable rule such as malware, canary, tenant_deny, or disallowed license rule)"))
		}
		cleanReason, err := pkgpolicy.ValidateOverrideReason(overrideReason)
		if err != nil {
			return usageError("%w", err)
		}
		for _, v := range eval.Blocked {
			_, postErr := pkgpolicy.PostOverride(ctx, client, pkgpolicy.OverrideRequest{
				Ecosystem:      string(v.Package.Ecosystem),
				PackageName:    v.Package.Name,
				PackageVersion: v.Package.Version,
				Rule:           v.Rule,
				Reason:         cleanReason,
				Command:        command,
			})
			if postErr != nil && settings.OverrideNotifySecurity {
				return withExitCode(ExitFindings, fmt.Errorf("cannot notify security team of package override: %w", postErr))
			}
		}
		fmt.Fprintf(errOut, "Package firewall: break-glass override recorded (%s) and security team notified.\n", chat.SafeLine(cleanReason))
		return nil
	}

	fmt.Fprint(errOut, report.Text())
	if eval.Overridable {
		fmt.Fprintf(errOut, "  To override (notifies security team): %s\n", pkgpolicy.OverrideCommandHint(args))
	}
	for _, v := range eval.Blocked {
		if v.Requestable {
			fmt.Fprintf(errOut, "  To request an exception: %s\n", pkgpolicy.ExceptionRequestHint(v.Package))
		}
	}
	return packagesExit(report)
}

func runNativeManager(ctx context.Context, args []string) error {
	var path string
	var locked bool
	var err error
	if managedSettings.Present() && managedSettings.RequiredGuardrails.ManagedTools {
		manager, e := managedToolManager()
		if e != nil {
			return e
		}
		path, _, locked, err = manager.ResolveWithRevision(ctx, args[0], ".")
	} else if managedGateway() != "" {
		path, err = managedManagerPath(managedSettings, args[0])
	} else {
		path, err = nativeFirewallPath(args[0])
	}
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	me, err := os.Stat(self)
	if err != nil {
		return err
	}
	manager, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || !manager.Mode().IsRegular() || os.SameFile(me, manager) {
		return errors.New("the package manager must be a separate executable on an absolute PATH")
	}
	env := slices.DeleteFunc(os.Environ(), func(entry string) bool { return strings.HasPrefix(strings.ToUpper(entry), "NULLIFY_") })
	if host := managedGateway(); host != "" {
		env, err = managedClientEnv(args[0], host, env)
		if err != nil {
			return err
		}
	}
	if locked {
		env, err = lockedToolEnv(env, me, args[0])
		if err != nil {
			return err
		}
	}
	return execManager(path, args, env)
}

var packagesAliasesCmd = &cobra.Command{
	Use:   "aliases [manager...]",
	Short: "Print shell aliases for the installed package managers",
	Args:  cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		toolMode := managedSettings.Present() && managedSettings.RequiredGuardrails.ManagedTools
		group := "packages"
		if toolMode {
			group = "tools"
		}
		if len(args) == 0 {
			if toolMode {
				args = toolchain.Names()
			} else {
				for name := range packageManagers {
					args = append(args, name)
				}
			}
			slices.Sort(args)
		}
		for _, name := range args {
			if _, ok := packageManagers[name]; !ok && (!toolMode || !additionalTool(name)) {
				return usageError("unsupported package manager")
			}
		}
		powerShell, _ := cmd.Flags().GetBool("powershell")
		binary, err := os.Executable()
		if err != nil {
			return err
		}
		for _, name := range args {
			if powerShell {
				fmt.Fprintf(cmd.OutOrStdout(), "function global:%s { & '%s' %s run -- %s @args }\n", name, strings.ReplaceAll(binary, "'", "''"), group, name)
				continue
			}
			invocation, err := shellJoin([]string{binary, group, "run", "--", name})
			if err != nil {
				return err
			}
			alias, err := shellJoin([]string{invocation})
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "alias %s=%s\n", name, alias)
		}
		return nil
	},
}
