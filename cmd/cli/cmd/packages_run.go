package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/spf13/cobra"
)

var packageManagers = map[string]pkgpolicy.Ecosystem{
	"npm": "npm", "npx": "npm", "pnpm": "npm", "pnpx": "npm", "yarn": "npm", "bun": "npm", "bunx": "npm",
	"pip": "pypi", "pip3": "pypi", "uv": "pypi", "uvx": "pypi", "pipx": "pypi", "poetry": "pypi", "pdm": "pypi", "pipenv": "pypi",
	"conda": "conda", "mamba": "conda", "micromamba": "conda", "pixi": "conda",
	"deno": "npm", "volta": "npm", "cargo": pkgpolicy.EcosystemCargo, "go": pkgpolicy.EcosystemGo,
	"gem": pkgpolicy.EcosystemGem, "bundle": pkgpolicy.EcosystemGem,
}

var packagesRunCmd = &cobra.Command{
	Use:   "run -- <manager> [arguments...]",
	Short: "Check package policy before running the installed package manager",
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		eco, ok := packageManagers[args[0]]
		if !ok || cmd.ArgsLenAtDash() != 0 {
			return usageError("use packages run -- followed by a supported manager and its arguments")
		}
		required, _ := cmd.Flags().GetBool("managed")
		if err := validateManagedRun(managedSettings, args, required, os.Environ()); err != nil {
			return err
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
			report := newPackageChecker(ctx, cmd.ErrOrStderr(), 0).Check(ctx, pkgs)
			report.DenyUnchecked = true
			if report.Outcome() != pkgpolicy.OutcomeAllowed {
				fmt.Fprint(cmd.ErrOrStderr(), report.Text())
				return packagesExit(report)
			}
			for _, v := range report.Verdicts {
				if v.Reason != "" {
					fmt.Fprintln(cmd.ErrOrStderr(), v.Line())
				}
			}
		}
		if host := managedGateway(); host != "" && (!install || !slices.ContainsFunc(pkgs, func(p pkgpolicy.Package) bool { return p.Ecosystem == eco })) {
			if err := pkgpolicy.CheckGateway(ctx, host, eco); err != nil {
				return err
			}
		}
		return runNativeManager(args)
	},
}

func runNativeManager(args []string) error {
	var path string
	var err error
	if managedGateway() != "" {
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
	return execManager(path, args, env)
}

var packagesAliasesCmd = &cobra.Command{
	Use:   "aliases [manager...]",
	Short: "Print shell aliases for the installed package managers",
	Args:  cobra.ArbitraryArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			for name := range packageManagers {
				args = append(args, name)
			}
			slices.Sort(args)
		}
		for _, name := range args {
			if _, ok := packageManagers[name]; !ok {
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
				fmt.Fprintf(cmd.OutOrStdout(), "function global:%s { & '%s' packages run -- %s @args }\n", name, strings.ReplaceAll(binary, "'", "''"), name)
				continue
			}
			invocation, err := shellJoin([]string{binary, "packages", "run", "--", name})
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
