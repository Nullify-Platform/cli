package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/integrate"
	"github.com/spf13/cobra"
)

// errNoTerminal is the error of an integration that needs a confirmation that nobody can give.
var errNoTerminal = errors.New("nothing changed: run again in a terminal to confirm, or pass --yes")

var integrateFlags struct {
	scope       string
	yes         bool
	dryRun      bool
	managed     bool
	print       bool
	cliPath     string
	restrictMCP bool
	os          string
	mcpURL      string
}

var integrateCmd = &cobra.Command{
	Use:       "integrate <" + strings.Join(integrate.Targets, "|") + "|all>",
	Short:     "Connect Nullify to a coding agent or editor",
	ValidArgs: append(append([]string{}, integrate.Targets...), "all"),
	Long: `Connects Nullify to a coding agent or editor: the Nullify MCP server, the guidance to check packages and scan for
secrets, and the hooks that do these checks. 'all' sets up every coding agent that it finds on this computer. Before
it changes a file it shows the file and a diff, then asks. With no terminal it changes nothing unless you pass --yes.
A second run changes nothing. It keeps every other setting in the file and makes a copy, <file>.nullify-bak, before
the first change.

The hooks check each package install, commit and push before it runs, scan each changed file for secrets, and check
the changes again when the agent finishes. They run on your computer. They belong to your user account,
so only --scope user adds them. A project file would run them for everyone who opens the project.

When you signed in through Nullify (nullify.ai) and the hosted Nullify MCP server answers, the MCP server is the
hosted one, which you sign in to in the browser. Otherwise it is the local server, 'nullify mcp serve', and the
output says why.

  claude-code    MCP server, and the commands to add the Nullify plugin, which has the hooks
  codex          MCP server, AGENTS.md, and the commands to add the Nullify plugin, which has the hooks
  cursor         MCP server; a rule (project); hooks (user)
  copilot        GitHub Copilot CLI and app: MCP server, instructions; hooks (user)
  gemini         Gemini CLI: MCP server, GEMINI.md; hooks (user)
  antigravity    Google Antigravity: MCP server, guidance; hooks (user)
  opencode       OpenCode 2: MCP server, AGENTS.md; a plugin that runs the hooks (user)
  kiro           MCP server, a steering file; hooks (user)
  devin          Devin CLI and Devin Desktop: MCP server, a rule; hooks (user)
  junie          JetBrains Junie: MCP server, AGENTS.md; hooks (user)
  vscode         MCP server (project), and how to add the nullify.nullify-vscode extension
  visual-studio  MCP server
  jetbrains      prints the AI Assistant entry and where to paste it; writes nothing
  xcode          prints the command and where to add it; writes nothing

With --managed --print it prints the payloads that an administrator deploys with device management for one
operating system (--os, default this one), and their paths. It never writes a system path. 'all' prints every
target that has one. Every hook and MCP command uses the absolute path of the CLI: --cli-path, else the standard install path
(/opt/nullify/bin/nullify, or C:\Program Files\Nullify\bin\nullify.exe on Windows). --mcp-url names the hosted
MCP server; without it the hosted server is the one of the Nullify router you signed in through (nullify.ai when
you did not sign in through one). The output prints a hosted and a local variant and says which one
to deploy, from a check of the hosted server. For a self-hosted installation, which has no hosted MCP server, it
prints only the local variant. --restrict-mcp adds MCP allowlists that block every other
MCP server.`,
	Example: `  nullify integrate claude-code
  nullify integrate codex --dry-run
  nullify integrate cursor --scope user --yes
  nullify integrate all --scope user
  nullify integrate all --managed --print
  nullify integrate codex --managed --print --os windows --mcp-url https://api.nullify.ai/mcp`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		target := args[0]

		if integrateFlags.managed || integrateFlags.print {
			if !integrateFlags.managed || !integrateFlags.print {
				return usageError("--managed and --print go together: nullify prints managed payloads and never writes a system path")
			}
			hostedURL := integrateFlags.mcpURL
			if hostedURL == "" {
				url, err := managedMCPURL(signedInAuthHost(cmd.Context()))
				if err != nil {
					return err
				}
				hostedURL = url
			}
			options := integrate.ManagedOptions{
				Target:      target,
				OS:          integrateFlags.os,
				CLIPath:     integrateFlags.cliPath,
				RestrictMCP: integrateFlags.restrictMCP,
			}
			local, err := integrate.Managed(options)
			if err != nil {
				return usageError("%w", err)
			}
			if hostedURL == "" {
				fmt.Fprint(out, "Your Nullify is self-hosted, so the hosted Nullify MCP server does not serve it. Deploy the local server, 'nullify mcp serve'.\n\n"+local.Render())
			} else {
				options.MCPURL = hostedURL
				hosted, err := integrate.Managed(options)
				if err != nil {
					return usageError("%w", err)
				}

				probeErr := integrate.ProbeHostedMCP(cmd.Context(), &http.Client{Timeout: 10 * time.Second}, hostedURL)
				fmt.Fprint(out, managedVariants(hostedURL, probeErr, hosted.Render(), local.Render()))
			}
			if target == "claude-code" || target == "all" {
				integrateClaudeVersion(cmd)
			}
			return nil
		}
		if integrateFlags.cliPath != "" || integrateFlags.restrictMCP || integrateFlags.mcpURL != "" || cmd.Flags().Changed("os") {
			return usageError("--cli-path, --restrict-mcp, --os and --mcp-url go with --managed --print")
		}

		env, err := integrateEnv()
		if err != nil {
			return err
		}
		env.MCPURL, env.MCPNote = hostedMCP(cmd.Context())
		if target != "all" {
			return integrateTarget(cmd, env, target)
		}

		found := integrate.Installed(env, func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		})
		if len(found) == 0 {
			fmt.Fprintln(out, "Nullify found no coding agent on this computer. Name one: nullify "+cmd.Use)
			return nil
		}
		fmt.Fprintf(out, "Found: %s\n", strings.Join(found, ", "))
		var errs []error
		for _, name := range found {
			fmt.Fprintf(out, "\n## %s\n", name)
			if err := integrateTarget(cmd, env, name); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
			}
		}
		return errors.Join(errs...)
	},
}

// integrateTarget plans, shows, confirms and makes the changes for one target.
func integrateTarget(cmd *cobra.Command, env integrate.Env, target string) error {
	out := cmd.OutOrStdout()
	plan, err := integrate.Build(env, target, integrateFlags.scope)
	switch {
	case errors.Is(err, integrate.ErrUnknownTarget), errors.Is(err, integrate.ErrUnknownScope), errors.Is(err, integrate.ErrScopeNotSupported):
		return usageError("%w", err)
	case err != nil:
		return err
	}

	fmt.Fprint(out, plan.Render())
	if target == "claude-code" {
		integrateClaudeVersion(cmd)
	}
	switch {
	case plan.Empty() && len(plan.Unchanged) == 0:
		return nil
	case plan.Empty():
		fmt.Fprintf(out, "Nullify is already set up for %s. Nothing to change.\n", target)
		return nil
	case integrateFlags.dryRun:
		fmt.Fprintln(out, "Dry run: nothing changed.")
		return nil
	case !integrateFlags.yes && !stdinIsTTY():
		return usageError("%w", errNoTerminal)
	}

	if !integrateFlags.yes {
		ok, err := confirm(bufio.NewReader(cmd.InOrStdin()), out, "Make these changes? [y/N]: ")
		if err != nil {
			return fmt.Errorf("read the answer: %w", err)
		}
		if !ok {
			fmt.Fprintln(out, "Nothing changed.")
			return nil
		}
	}

	done, err := integrate.Apply(cmd.Context(), env, plan)
	for _, line := range done {
		fmt.Fprintln(out, line)
	}
	if err != nil {
		return err
	}
	if selected, err := resolveHostE(cmd.Context()); err == nil {
		if err := rememberCABundle(selected); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "Nullify is set up for %s.\n", target)
	return nil
}

func init() {
	fs := integrateCmd.Flags()
	fs.StringVar(&integrateFlags.scope, "scope", "", "Where to set up: project (the default) or user")
	fs.BoolVarP(&integrateFlags.yes, "yes", "y", false, "Make the changes without asking")
	fs.BoolVar(&integrateFlags.dryRun, "dry-run", false, "Show the changes and make none")
	fs.BoolVar(&integrateFlags.managed, "managed", false, "With --print, show the payloads for device management")
	fs.BoolVar(&integrateFlags.print, "print", false, "With --managed, print the payloads; nothing is written")
	fs.StringVar(&integrateFlags.cliPath, "cli-path", "", "With --managed, the absolute path of the CLI on the managed devices")
	fs.BoolVar(&integrateFlags.restrictMCP, "restrict-mcp", false, "With --managed, add MCP allowlists that block every other MCP server")
	fs.StringVar(&integrateFlags.os, "os", managedOS(runtime.GOOS), "With --managed, the operating system of the payloads: "+strings.Join(integrate.ManagedOSes, ", "))
	fs.StringVar(&integrateFlags.mcpURL, "mcp-url", "", "With --managed, the https URL of the hosted Nullify MCP server")
	rootCmd.AddCommand(integrateCmd)
}

// managedOS returns the --os value of goos.
func managedOS(goos string) string {
	switch goos {
	case "darwin":
		return integrate.OSMacOS
	case "windows":
		return integrate.OSWindows
	}
	return integrate.OSLinux
}

// integrateClaudeVersion prints a note when Claude Code is too old for the blocking package hook, or when its
// version could not be checked.
func integrateClaudeVersion(cmd *cobra.Command) {
	env, err := integrateEnv()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Nullify could not check the Claude Code version: %v\n", err)
		return
	}
	if note := integrate.ClaudeVersionNote(cmd.Context(), env); note != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), note)
	}
}

// managedVariants prints the hosted and the local variant of the managed payloads, and says which one the probe of
// hostedURL picked. Both are printed, because the administrator deploys to devices that this computer may not
// represent.
func managedVariants(hostedURL string, probeErr error, hosted, local string) string {
	var b strings.Builder
	if probeErr == nil {
		fmt.Fprintf(&b, "Probe: the hosted Nullify MCP server at %s answered with an OAuth sign-in challenge, so variant A (hosted) is the one to deploy. Variant B (local) is the fallback.\n", hostedURL)
	} else {
		fmt.Fprintf(&b, "Warning: %v. Variant B (local 'nullify mcp serve') is the one to deploy until the hosted server answers. Variant A (hosted) is printed for when it does.\n", probeErr)
	}
	b.WriteString("\n##### Variant A: hosted MCP server #####\n\n")
	b.WriteString(hosted)
	b.WriteString("\n##### Variant B: local MCP server #####\n\n")
	b.WriteString(local)
	return b.String()
}

// signedInAuthHost returns the host that this computer signs in to, or "" when it has no sign-in.
func signedInAuthHost(ctx context.Context) string {
	host, err := resolveHostE(ctx)
	if err != nil {
		return ""
	}
	authHost, err := auth.AuthHostFor(host)
	if err != nil {
		return ""
	}
	return authHost
}

// managedMCPURL returns the hosted MCP server for managed payloads: the one of the Nullify router that authHost
// belongs to, else the one of the default router. It returns "" for a self-hosted installation, which no hosted
// server serves.
func managedMCPURL(authHost string) (string, error) {
	if instance.IsSelfHosted(authHost) {
		return "", nil
	}

	router, ok := auth.RouterFor(authHost)
	if !ok {
		router, ok = auth.RouterFor(auth.RouterHost)
	}
	if !ok {
		return "", fmt.Errorf("nullify has no router for its default host %q, so it cannot name the hosted MCP server: give --mcp-url", auth.RouterHost)
	}
	return integrate.HostedMCPURL(router.AuthHost), nil
}

// hostedMCP returns the hosted MCP server of the router that the user signed in through, when it answers. Else it
// returns no URL and the reason that the integration uses the local server.
func hostedMCP(ctx context.Context) (mcpURL, note string) {
	const local = " The MCP server is the local server, 'nullify mcp serve'."
	host, err := resolveHostE(ctx)
	if err != nil {
		return "", "Nullify has no sign-in on this computer, so it cannot use the hosted Nullify MCP server." + local
	}
	authHost, err := auth.AuthHostFor(host)
	if err != nil {
		return "", fmt.Sprintf("Nullify could not read its sign-in details (%v)."+local, err)
	}
	router, ok := auth.RouterFor(authHost)
	if !ok {
		return "", "You did not sign in through Nullify (nullify.ai), so the hosted Nullify MCP server does not serve your instance." + local
	}

	mcpURL = integrate.HostedMCPURL(router.AuthHost)
	client := &http.Client{Timeout: 10 * time.Second}
	if err := integrate.ProbeHostedMCP(ctx, client, mcpURL); err != nil {
		return "", fmt.Sprintf("Nullify checked the hosted MCP server at %s: %v."+local, mcpURL, err)
	}
	return mcpURL, ""
}

func integrateEnv() (integrate.Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return integrate.Env{}, fmt.Errorf("find the home directory: %w", err)
	}
	dir, err := os.Getwd()
	if err != nil {
		return integrate.Env{}, fmt.Errorf("find the working directory: %w", err)
	}
	cli, err := integrateCLIPath()
	if err != nil {
		return integrate.Env{}, err
	}
	return integrate.Env{
		Home:     home,
		Dir:      dir,
		OS:       managedOS(runtime.GOOS),
		CLI:      cli,
		Getenv:   os.Getenv,
		LookPath: exec.LookPath,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
	}, nil
}

// integrateCLIPath returns the path that hooks run. It is the nullify on PATH when that is this program, because
// a package manager keeps that path across upgrades, else the path of this program.
func integrateCLIPath() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find the path of the nullify command: %w", err)
	}
	onPath, err := exec.LookPath("nullify")
	if err != nil {
		return self, nil
	}
	a, errSelf := os.Stat(self)
	b, errPath := os.Stat(onPath)
	if errSelf == nil && errPath == nil && os.SameFile(a, b) {
		return filepath.Abs(onPath)
	}
	return self, nil
}
