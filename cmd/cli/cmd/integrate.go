package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/nullify-platform/cli/internal/integrate"
	"github.com/spf13/cobra"
)

// errNoTerminal is the error of an integration that needs a confirmation that nobody can give.
var errNoTerminal = errors.New("nothing changed: run again in a terminal to confirm, or pass --yes")

var integrateFlags struct {
	scope   string
	yes     bool
	dryRun  bool
	managed bool
	print   bool
}

var integrateCmd = &cobra.Command{
	Use:       "integrate <" + strings.Join(integrate.Targets, "|") + ">",
	Short:     "Connect Nullify to a coding agent or editor",
	ValidArgs: append(append([]string{}, integrate.Targets...), "all"),
	Long: `Connects Nullify to a coding agent or editor: the Nullify MCP server, and for agents the guidance to check
packages and scan for secrets. Before it changes a file it shows the file and a diff, then asks. With no terminal it
changes nothing unless you pass --yes. A second run changes nothing. It keeps every other setting in the file and
makes a copy, <file>.nullify-bak, before the first change.

  claude-code  .mcp.json (project) or 'claude mcp add --scope user' (user), and the commands to add the Nullify plugin
  codex        ~/.codex/config.toml [mcp_servers.nullify], and a marked block in AGENTS.md
  cursor       .cursor/mcp.json and .cursor/rules/nullify.mdc (project), or ~/.cursor/mcp.json (user)
  vscode       .vscode/mcp.json, and how to add the nullify.nullify-vscode extension
  windsurf     prints the entry and where to paste it; writes nothing
  jetbrains    prints the entry and where to paste it; writes nothing

With --managed --print it prints the payloads that an administrator deploys with device management, and their paths
on each platform. It never writes a system path. 'all' prints every target.`,
	Example: `  nullify integrate claude-code
  nullify integrate codex --dry-run
  nullify integrate cursor --scope user --yes
  nullify integrate all --managed --print`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		target := args[0]

		if integrateFlags.managed || integrateFlags.print {
			if !integrateFlags.managed || !integrateFlags.print {
				return usageError("--managed and --print go together: nullify prints managed payloads and never writes a system path")
			}
			text, err := integrate.Managed(target)
			if err != nil {
				return usageError("%w", err)
			}
			fmt.Fprint(out, text)
			return nil
		}

		env, err := integrateEnv()
		if err != nil {
			return err
		}
		plan, err := integrate.Build(env, target, integrateFlags.scope)
		switch {
		case errors.Is(err, integrate.ErrUnknownTarget), errors.Is(err, integrate.ErrUnknownScope), errors.Is(err, integrate.ErrScopeNotSupported):
			return usageError("%w", err)
		case err != nil:
			return err
		}

		fmt.Fprint(out, plan.Render())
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
		fmt.Fprintf(out, "Nullify is set up for %s.\n", target)
		return nil
	},
}

func init() {
	fs := integrateCmd.Flags()
	fs.StringVar(&integrateFlags.scope, "scope", "", "Where to set up: project (the default) or user")
	fs.BoolVarP(&integrateFlags.yes, "yes", "y", false, "Make the changes without asking")
	fs.BoolVar(&integrateFlags.dryRun, "dry-run", false, "Show the changes and make none")
	fs.BoolVar(&integrateFlags.managed, "managed", false, "With --print, show the payloads for device management")
	fs.BoolVar(&integrateFlags.print, "print", false, "With --managed, print the payloads; nothing is written")
	rootCmd.AddCommand(integrateCmd)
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
	return integrate.Env{
		Home:     home,
		Dir:      dir,
		Getenv:   os.Getenv,
		LookPath: exec.LookPath,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
	}, nil
}
