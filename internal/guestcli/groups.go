package guestcli

import (
	"fmt"
	"os"
	"slices"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/internal/termsafe"
)

// group is a set of tools for one kind of connected product. The tools come
// from the catalog of the session.
type group struct {
	name    string
	aliases []string
	kind    string
	short   string
}

var groups = []group{
	{name: "slack", aliases: []string{"teams", "messaging"}, kind: "messaging", short: "Read and write chat messages (Slack or Teams)"},
	{name: "tickets", aliases: []string{"linear", "jira", "ticketing"}, kind: "ticketing", short: "Read and write tickets (Linear, Jira and others)"},
	{name: "telemetry", kind: "telemetry", short: "Search logs, traces and metrics"},
	{name: "cloud", kind: "cloud", short: "Read cloud accounts and resources"},
	{name: "github", aliases: []string{"git-provider"}, kind: "git", short: "Search code and read commits, pull requests and CI"},
}

func (g group) has(category, integration string) bool {
	return integration == g.kind || category == g.kind || category == g.name
}

// filter returns the part of the catalog that belongs to the group.
func (g group) filter(catalog Catalog) Catalog {
	return Catalog{
		Approvals: catalog.Approvals,
		Tools:     slices.DeleteFunc(slices.Clone(catalog.Tools), func(t Tool) bool { return !g.has(t.Category, t.Integration) }),
		Integrations: slices.DeleteFunc(slices.Clone(catalog.Integrations), func(i Integration) bool {
			return i.Kind != g.kind
		}),
		Unavailable: slices.DeleteFunc(slices.Clone(catalog.Unavailable), func(t Unavailable) bool { return !g.has(t.Category, "") }),
	}
}

// newGroupCmd returns the command of a group. The names, inputs and help of
// its tools are known only after a call of the gateway, so it passes its
// arguments to a command tree that it builds from the answer.
func newGroupCmd(g group) *cobra.Command {
	return &cobra.Command{
		Use:     g.name + " [tool] [flags]",
		Aliases: g.aliases,
		Short:   g.short,
		Long:    g.short + ".\n\nWithout a tool, it lists the tools of this session. Each input of a tool is a flag: read them with '<tool> --help'.",
		Example: fmt.Sprintf("  nullify %[1]s\n  nullify %[1]s <tool> --help\n  nullify %[1]s <tool> --<input> <value>", g.name),

		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newClient(os.Getenv)
			if err != nil {
				if slices.Contains(args, "--help") || slices.Contains(args, "-h") {
					return cmd.Help()
				}
				return err
			}
			catalog, err := c.catalog(cmd.Context())
			if err != nil {
				return err
			}
			root, err := g.tree(cmd, c, catalog)
			if err != nil {
				return err
			}
			root.SetArgs(append([]string{g.name}, args...))
			return root.ExecuteContext(cmd.Context())
		},
	}
}

func (g group) tree(parent *cobra.Command, c *client, catalog Catalog) (*cobra.Command, error) {
	root := &cobra.Command{Use: "nullify", SilenceErrors: true, SilenceUsage: true}
	root.CompletionOptions.DisableDefaultCmd = true
	root.SetHelpCommand(&cobra.Command{Use: "no-help", Hidden: true})
	root.PersistentFlags().AddFlagSet(parent.InheritedFlags())
	root.SetIn(parent.InOrStdin())
	root.SetOut(parent.OutOrStdout())
	root.SetErr(parent.ErrOrStderr())
	root.SetHelpFunc(parent.HelpFunc())
	prepare(root)

	own := g.filter(catalog)
	var asJSON bool
	list := &cobra.Command{
		Use: g.name, Short: parent.Short, Long: parent.Long, Example: parent.Example,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}
			return g.missing(catalog, args[0])
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return printCatalog(cmd, asJSON, own) },
	}
	list.Flags().BoolVar(&asJSON, "json", false, "Print JSON (the default when stdout is not a terminal)")
	root.AddCommand(list)

	for _, tool := range own.Tools {
		cmd, err := newToolCmd(c, tool)
		if err != nil {
			return nil, err
		}
		list.AddCommand(cmd)
	}
	return root, nil
}

// missing says why the group has no tool with this name.
func (g group) missing(catalog Catalog, name string) error {
	integration := catalog.integration(g.kind)
	listed := slices.ContainsFunc(catalog.Unavailable, func(t Unavailable) bool { return t.Name == name })
	if !listed && !integration.Connected && integration.Reason != "" {
		return fmt.Errorf("%w: %s", ErrNotConnected, integration.Reason)
	}
	if _, err := catalog.tool(name); err != nil {
		return err
	}
	return fmt.Errorf("%w: %s is not a tool of this group, run 'nullify tools call %s'", ErrInput, name, name)
}

func newToolCmd(c *client, tool Tool) (*cobra.Command, error) {
	properties, err := tool.properties()
	if err != nil {
		return nil, err
	}

	var flags callFlags
	given := map[string]any{}
	cmd := &cobra.Command{
		Use:   tool.Name,
		Short: termsafe.Line(tool.Description),
		Long:  termsafe.Sanitize(tool.Description) + "\n\nAccess: " + tool.access() + ".",
		Args:  inputArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			input, err := flags.base(cmd.InOrStdin())
			if err != nil {
				return err
			}
			for name, value := range given {
				input[name] = value
			}
			return flags.callTool(cmd, c, tool, properties, input)
		},
	}
	if alias := kebab(tool.Name); alias != tool.Name {
		cmd.Aliases = []string{alias}
	}
	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		return pflag.NormalizedName(kebab(name))
	})
	flags.register(cmd)
	flags.registerArgs(cmd)
	addArgumentFlags(cmd.Flags(), properties, given)
	return cmd, nil
}
