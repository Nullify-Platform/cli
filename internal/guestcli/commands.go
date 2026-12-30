package guestcli

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nullify-platform/cli/internal/output"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/nullify-platform/cli/internal/termsafe"
)

const (
	apiTool       = "nullify_api"
	apiSearchTool = "nullify_api_search"

	defaultMaxBytes = 256 << 10
	defaultWait     = "10m"

	guestAnnotation = "nullify.guest"
)

// Commands returns the guest commands with a name of their own. They are
// hidden, and stop with ErrNoSession outside a sandbox guest. Apply shows
// them inside one.
func Commands() []*cobra.Command {
	commands := []*cobra.Command{newGuideCmd(), newRepoCmd(), newGitHubCmd()}
	for _, g := range groups {
		commands = append(commands, newGroupCmd(g))
	}
	for _, cmd := range commands {
		cmd.Hidden = true
		prepare(cmd)
	}
	return commands
}

// Apply turns root into the command tree of a sandbox guest. The tools and
// api commands of the gateway replace the commands with these names, and
// the help shows only what works in a guest. Every other command stays
// callable.
func Apply(root *cobra.Command) {
	for _, cmd := range []*cobra.Command{newToolsCmd(), newAPICmd()} {
		for _, existing := range root.Commands() {
			if existing.Name() == cmd.Name() {
				root.RemoveCommand(existing)
			}
		}
		prepare(cmd)
		root.AddCommand(cmd)
	}
	for _, cmd := range root.Commands() {
		cmd.Hidden = cmd.Annotations[guestAnnotation] == "" && cmd.Name() != "version"
	}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		f.Hidden = !slices.Contains(sharedFlags, f.Name)
	})
	root.Long = "Nullify CLI in a Nullify sandbox session. Code, tickets, chat, telemetry and the Nullify API are reachable with no login.\n\n" +
		"Run 'nullify guide' for the instructions and the exit codes."
}

func prepare(cmd *cobra.Command) {
	cmd.Annotations = map[string]string{guestAnnotation: "true"}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return fmt.Errorf("%w: %w", ErrInput, err)
	})
}

func inputArgs(check cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := check(cmd, args); err != nil {
			return fmt.Errorf("%w: %w", ErrInput, err)
		}
		return nil
	}
}

func newGuideCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "guide",
		Short:   "Print the instructions of this CLI for a coding agent",
		Long:    "Print short instructions for a coding agent in a Nullify sandbox: the commands, the rules and the exit codes.",
		Example: "  nullify guide",
		Args:    inputArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprint(cmd.OutOrStdout(), AgentInstructions())
			return err
		},
	}
}

// callFlags are the flags of every command that calls a tool.
type callFlags struct {
	json       bool
	raw        bool
	cursor     string
	maxBytes   int
	approvalID string
	wait       time.Duration

	args     string
	argsFile string
}

func (f *callFlags) register(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.BoolVar(&f.json, "json", false, "Print JSON (the default when stdout is not a terminal)")
	flags.BoolVar(&f.raw, "raw", false, "Print only the output of the tool, with nothing around it")
	flags.StringVar(&f.cursor, "cursor", "", "Read on from the nextCursor of an earlier result")
	flags.IntVar(&f.maxBytes, "max-bytes", defaultMaxBytes, "Stop reading more pages at this size; the first page is always complete")
	registerApproval(flags, &f.approvalID, &f.wait)
}

func (f *callFlags) registerArgs(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.args, "args", "", "All inputs as one JSON object")
	cmd.Flags().StringVar(&f.argsFile, "args-file", "", "File with the JSON object of the inputs, - for stdin")
}

func registerApproval(flags *pflag.FlagSet, id *string, wait *time.Duration) {
	flags.StringVar(id, "approval-id", "", "Id of an approval for this exact call")
	flags.DurationVar(wait, "wait", 0, "Wait for the approval, for example --wait=30m; --wait alone waits "+defaultWait)
	flags.Lookup("wait").NoOptDefVal = defaultWait
}

func (f *callFlags) base(stdin io.Reader) (map[string]any, error) {
	switch {
	case f.argsFile != "" && f.args != "":
		return nil, fmt.Errorf("%w: use --args or --args-file, not both", ErrInput)
	case f.argsFile != "":
		data, err := readInput(f.argsFile, stdin)
		if err != nil {
			return nil, err
		}
		return decodeObject("--args-file", data)
	case f.args != "":
		return decodeObject("--args", []byte(f.args))
	}
	return map[string]any{}, nil
}

func (f *callFlags) run(cmd *cobra.Command, c *client, tool string, args map[string]any, read bool) error {
	res, err := c.run(cmd.Context(), call{
		tool: tool, args: args, read: read, cursor: f.cursor, maxBytes: f.maxBytes, approvalID: f.approvalID, wait: f.wait,
	})
	if res == nil {
		return err
	}
	if printErr := f.print(cmd, res); printErr != nil {
		return printErr
	}
	switch {
	case res.NextCursor != "":
		output.Msg(cmd, "There is more output. Run the same command with --cursor %s", shellQuote(res.NextCursor))
	case res.Truncated:
		output.Msg(cmd, "The output was cut. Do not run a change again to see more of it.")
	}
	return err
}

func (f *callFlags) print(cmd *cobra.Command, res *result) error {
	if f.raw && res.Status != codeApprovalRequired {
		return writeText(cmd.OutOrStdout(), res.text)
	}
	return printDocument(cmd, f.json, res, func(w io.Writer) error {
		return writeText(w, res.text)
	})
}

// printDocument writes v as JSON or YAML, and calls text for a terminal.
func printDocument(cmd *cobra.Command, asJSON bool, v any, text func(io.Writer) error) error {
	if !asJSON && output.Format(cmd) == "table" {
		return text(cmd.OutOrStdout())
	}
	raw, err := encode(v)
	if err != nil {
		return err
	}
	if asJSON || output.Format(cmd) == "json" {
		_, err = cmd.OutOrStdout().Write(append(termsafe.JSON(raw), '\n'))
		return err
	}
	return output.Print(cmd, raw)
}

// writeText writes text with a line end. It removes control characters only
// for a terminal, so a pipe gets every byte.
func writeText(w io.Writer, text string) error {
	if f, ok := w.(*os.File); ok && terminal.IsInteractive(f) {
		text = termsafe.Sanitize(text)
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	_, err := io.WriteString(w, text)
	return err
}

func newToolsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "List, describe and call every tool of this session",
		Long:  "List, describe and call the tools that the Nullify gateway offers to this session. The list depends on your permissions and the connected products.",
		Example: "  nullify tools list\n" +
			"  nullify tools describe <name>\n" +
			"  nullify tools call <name> --arg key=value",
	}
	cmd.AddCommand(newToolsListCmd(), newToolsDescribeCmd(), newToolsCallCmd())
	return cmd
}

func newToolsListCmd() *cobra.Command {
	var asJSON bool
	var category string
	cmd := &cobra.Command{
		Use:     "list",
		Short:   "List the tools, the connected products and what is not available",
		Example: "  nullify tools list\n  nullify tools list --category git --json",
		Args:    inputArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			catalog, err := c.catalog(cmd.Context())
			if err != nil {
				return err
			}
			if category != "" {
				catalog.Tools = slices.DeleteFunc(catalog.Tools, func(t Tool) bool { return t.Category != category })
				catalog.Unavailable = slices.DeleteFunc(catalog.Unavailable, func(t Unavailable) bool { return t.Category != category })
			}
			return printCatalog(cmd, asJSON, catalog)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print JSON (the default when stdout is not a terminal)")
	cmd.Flags().StringVar(&category, "category", "", "Show only the tools of this category")
	return cmd
}

// printCatalog prints the tools without their input schemas, which would
// fill the context of an agent.
func printCatalog(cmd *cobra.Command, asJSON bool, catalog Catalog) error {
	for i := range catalog.Tools {
		catalog.Tools[i].InputSchema = nil
	}
	return printDocument(cmd, asJSON, catalog, func(w io.Writer) error {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "TOOL\tACCESS\tCATEGORY\tDESCRIPTION")
		for _, t := range catalog.Tools {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", output.Cell(t.Name, 0), t.access(), output.Cell(t.Category, 0), output.Cell(t.Description, 100))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, i := range catalog.Integrations {
			if !i.Connected {
				_, _ = fmt.Fprintf(w, "Not connected: %s. %s\n", output.Cell(i.Kind, 0), termsafe.Line(i.Reason))
			}
		}
		return nil
	})
}

func (t Tool) access() string {
	switch {
	case t.ReadOnly:
		return "read"
	case t.ApprovalPolicy == "required":
		return "write, needs approval"
	}
	return "write"
}

func newToolsDescribeCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "describe <name>",
		Short:   "Show the inputs of one tool",
		Example: "  nullify tools describe <name> --json",
		Args:    inputArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, tool, err := lookup(cmd, args[0])
			if err != nil {
				return err
			}
			properties, err := tool.properties()
			if err != nil {
				return err
			}
			return printDocument(cmd, asJSON, tool, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "%s (%s)\n%s\n\nInputs:\n", termsafe.Line(tool.Name), tool.access(), termsafe.Sanitize(tool.Description))
				for _, p := range properties {
					_, _ = fmt.Fprintf(w, "  %-20s %s\n", termsafe.Line(p.name), p.usage())
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print JSON (the default when stdout is not a terminal)")
	return cmd
}

func lookup(cmd *cobra.Command, name string) (*client, Tool, error) {
	c, err := newClient(os.Getenv)
	if err != nil {
		return nil, Tool{}, err
	}
	catalog, err := c.catalog(cmd.Context())
	if err != nil {
		return nil, Tool{}, err
	}
	tool, err := catalog.tool(name)
	return c, tool, err
}

func newToolsCallCmd() *cobra.Command {
	var flags callFlags
	var pairs []string
	cmd := &cobra.Command{
		Use:   "call <name>",
		Short: "Call one tool",
		Long: "Call one tool. The type of each --arg comes from the input schema of the tool. The command reads the next pages of a read by itself.\n\n" +
			"JSON output has the fields tool, status, output, truncated and nextCursor. Use --raw for the output alone.",
		Example: "  nullify tools call <name> --arg query=login --arg limit=20\n" +
			"  nullify tools call <name> --args '{\"query\":\"login\"}'\n" +
			"  nullify tools call <name> --args-file - < input.json",
		Args: inputArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			input, err := flags.base(cmd.InOrStdin())
			if err != nil {
				return err
			}
			c, tool, err := lookup(cmd, args[0])
			if err != nil {
				return err
			}
			properties, err := tool.properties()
			if err != nil {
				return err
			}
			if err := applyPairs(input, properties, pairs); err != nil {
				return err
			}
			return flags.callTool(cmd, c, tool, properties, input)
		},
	}
	flags.register(cmd)
	flags.registerArgs(cmd)
	cmd.Flags().StringArrayVar(&pairs, "arg", nil, "One input as name=value; repeat for more")
	return cmd
}

func (f *callFlags) callTool(cmd *cobra.Command, c *client, tool Tool, properties []property, args map[string]any) error {
	if err := requireArguments(args, properties); err != nil {
		return err
	}
	read := tool.ReadOnly || (tool.Name == apiTool && args["method"] == http.MethodGet)
	return f.run(cmd, c, tool.Name, args, read)
}

func newAPICmd() *cobra.Command {
	var flags callFlags
	var query []string
	var body, bodyFile string
	cmd := &cobra.Command{
		Use:   "api <METHOD> <path>",
		Short: "Call any route of the Nullify API",
		Long: "Call any route of the public Nullify API with your permissions. Find routes with 'nullify api search'. Do not send a tenant: the gateway sets it.\n\n" +
			"JSON output has the fields tool, status, output, truncated and nextCursor. Use --raw for the answer alone.",
		Example: "  nullify api search findings\n" +
			"  nullify api GET /admin/findings --query limit=20\n" +
			"  nullify api POST /some/route --body '{\"name\":\"value\"}'",
		Args: inputArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			input, err := apiInput(args[0], args[1], query)
			if err != nil {
				return err
			}
			if body != "" && bodyFile != "" {
				return fmt.Errorf("%w: use --body or --body-file, not both", ErrInput)
			}
			if bodyFile != "" {
				data, err := readInput(bodyFile, cmd.InOrStdin())
				if err != nil {
					return err
				}
				body = string(data)
			}
			if body != "" {
				if input["body"], err = decodeObject("the body", []byte(body)); err != nil {
					return err
				}
			}
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			return flags.run(cmd, c, apiTool, input, input["method"] == http.MethodGet)
		},
	}
	flags.register(cmd)
	cmd.Flags().StringArrayVar(&query, "query", nil, "One query parameter as name=value; repeat for more")
	cmd.Flags().StringVar(&body, "body", "", "JSON object to send")
	cmd.Flags().StringVar(&bodyFile, "body-file", "", "File with the JSON object to send, - for stdin")
	cmd.AddCommand(newAPISearchCmd())
	return cmd
}

func apiInput(method, target string, query []string) (map[string]any, error) {
	method = strings.ToUpper(method)
	if !slices.Contains([]string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}, method) {
		return nil, fmt.Errorf("%w: %q is not a method, use GET, POST, PUT, PATCH or DELETE", ErrInput, method)
	}
	path, values, err := splitPath(target)
	if err != nil {
		return nil, err
	}
	for _, pair := range query {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("%w: --query takes name=value, not %q", ErrInput, pair)
		}
		values.Add(name, value)
	}

	input := map[string]any{"method": method, "path": path}
	if len(values) > 0 {
		params := map[string]any{}
		for name, list := range values {
			params[name] = list
			if len(list) == 1 {
				params[name] = list[0]
			}
		}
		input["query"] = params
	}
	return input, nil
}

// splitPath separates the query from a path. It refuses a full URL, because
// the gateway decides on the host.
func splitPath(target string) (string, url.Values, error) {
	u, err := url.Parse(target)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	if u.Scheme != "" || u.Host != "" || u.Path == "" {
		return "", nil, fmt.Errorf("%w: %q is not a path", ErrInput, target)
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrInput, err)
	}
	return "/" + strings.TrimLeft(u.EscapedPath(), "/"), values, nil
}

func newAPISearchCmd() *cobra.Command {
	var flags callFlags
	var service, method string
	cmd := &cobra.Command{
		Use:     "search [words...]",
		Short:   "Find routes of the Nullify API",
		Example: "  nullify api search open findings\n  nullify api search --service admin --method GET",
		RunE: func(cmd *cobra.Command, args []string) error {
			input := map[string]any{}
			for name, value := range map[string]string{"query": strings.Join(args, " "), "service": service, "method": strings.ToUpper(method)} {
				if value != "" {
					input[name] = value
				}
			}
			c, err := newClient(os.Getenv)
			if err != nil {
				return err
			}
			return flags.run(cmd, c, apiSearchTool, input, true)
		},
	}
	flags.register(cmd)
	cmd.Flags().StringVar(&service, "service", "", "Show only the routes of this service")
	cmd.Flags().StringVar(&method, "method", "", "Show only the routes with this method")
	return cmd
}
