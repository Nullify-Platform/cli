package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const commandGroupAnnotation = "nullify.group"

// refuseUnknownSubcommands makes each command that only holds subcommands fail
// on a word that names none of them. Cobra checks this for the root command
// only: every other group prints its help and succeeds. Call it after all
// commands are registered.
func refuseUnknownSubcommands(cmd *cobra.Command) {
	for _, child := range cmd.Commands() {
		refuseUnknownSubcommands(child)
	}
	if !cmd.HasParent() || !cmd.HasSubCommands() || cmd.Runnable() {
		return
	}

	// A runnable command is listed in the help, so a group that has only
	// hidden or deprecated subcommands must be hidden itself.
	cmd.Hidden = !cmd.IsAvailableCommand()

	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[commandGroupAnnotation] = "true"

	// Cobra checks Args only on a runnable command. Args always fails, so the
	// setup in PersistentPreRunE does not start for a group.
	cmd.Args = groupArgs
	cmd.RunE = func(*cobra.Command, []string) error { return pflag.ErrHelp }

	flagError := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		if isCommandGroup(c) && c.Flags().NArg() > 0 {
			return groupArgs(c, c.Flags().Args())
		}
		return flagError(c, err)
	})
}

func isCommandGroup(cmd *cobra.Command) bool {
	return cmd.Annotations[commandGroupAnnotation] == "true"
}

// groupArgs asks for the help of a group that is called alone and refuses any
// other word.
func groupArgs(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return pflag.ErrHelp
	}

	cmd.SilenceUsage = true
	path := cmd.CommandPath()
	cmd.SuggestionsMinimumDistance = 2
	var suggestions string
	if names := cmd.SuggestionsFor(args[0]); len(names) > 0 {
		suggestions = "\n\nDid you mean this?\n\t" + strings.Join(names, "\n\t") + "\n"
	}
	return usageError("%w", &terminalError{err: fmt.Errorf("unknown command %q for %q%s\nRun '%s --help' for usage", args[0], path, suggestions, path)})
}
