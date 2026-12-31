package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const helpFooter = `Tab completion: nullify completion install
Help topics: nullify help completion | nullify help global-flags`

var helpTopics = map[string]string{
	"completion": `Tab completion for the Nullify CLI.

Install it for the current user:
  nullify completion install

Install writes the completion script and, for zsh and bash, a startup line
that loads it. Open a new shell, then press Tab. Tab completes commands,
flags, and known values such as --output, --severity, --priority, and --org.

Print a script without installing:
  nullify completion zsh
  nullify completion bash
  nullify completion fish
  nullify completion powershell`,
	"global-flags": `Flags that most Nullify commands share.

  --host           Nullify Cloud, a dedicated instance, or a self-hosted API
  --org            organization name or id
  --output         table, json, yaml, or sarif
  --ca-bundle      extra certificate authorities for a private CA
  --verbose        verbose logging
  --quiet          hide informational output`,
}

func ensureHelp(cmd *cobra.Command) {
	if embedding != nil || cmd == nil {
		return
	}
	applyHelp(cmd.Root())
}

func lazyHelp(cmd *cobra.Command, _ []string) {
	ensureHelp(cmd)
	printHelp(cmd)
}

func lazyUsage(cmd *cobra.Command) error {
	ensureHelp(cmd)
	printHelp(cmd)
	return nil
}

func applyHelp(root *cobra.Command) {
	if root.Annotations == nil {
		root.Annotations = map[string]string{}
	}
	if root.Annotations["nullify.help"] == "true" {
		walkCommands(root, registerPublicCompletions)
		return
	}
	root.Annotations["nullify.help"] = "true"
	root.SuggestionsMinimumDistance = 2
	root.SetHelpFunc(func(cmd *cobra.Command, _ []string) {
		printHelp(cmd)
	})
	root.SetUsageFunc(func(cmd *cobra.Command) error {
		printHelp(cmd)
		return nil
	})
	installHelpTopics(root)
	walkCommands(root, registerPublicCompletions)
}

func printHelp(cmd *cobra.Command) {
	cmd.InitDefaultHelpFlag()
	out := cmd.OutOrStdout()

	text := strings.TrimSpace(cmd.Long)
	if text == "" {
		text = strings.TrimSpace(cmd.Short)
	}
	if text != "" {
		fmt.Fprintln(out, rewriteHelpText(cmd, text))
		fmt.Fprintln(out)
	}

	fmt.Fprintln(out, "Usage:")
	if cmd.Runnable() && !isCommandGroup(cmd) {
		fmt.Fprintf(out, "  %s\n", cmd.UseLine())
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintf(out, "  %s [command]\n", cmd.CommandPath())
	}
	if len(cmd.Aliases) > 0 {
		fmt.Fprintf(out, "\nAliases:\n  %s\n", strings.Join(cmd.Aliases, ", "))
	}

	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(out, "\nCommands:")
		width := 0
		var visible []*cobra.Command
		for _, child := range cmd.Commands() {
			if !child.IsAvailableCommand() || child.IsAdditionalHelpTopicCommand() {
				continue
			}
			visible = append(visible, child)
			if n := len(child.Name()); n > width {
				width = n
			}
		}
		for _, child := range visible {
			fmt.Fprintf(out, "  %-*s  %s\n", width, child.Name(), child.Short)
		}
	}

	if example := rewriteExample(cmd); example != "" {
		fmt.Fprintln(out, "\nExamples:")
		for _, line := range strings.Split(example, "\n") {
			if strings.TrimSpace(line) == "" {
				fmt.Fprintln(out)
				continue
			}
			fmt.Fprintf(out, "  %s\n", strings.TrimRightFunc(line, unicode.IsSpace))
		}
	}

	printFlagSection(out, "Flags", localFlags(cmd))
	printFlagSection(out, "Global flags", cmd.InheritedFlags())
	fmt.Fprintln(out)
	fmt.Fprintln(out, helpFooter)
}

func localFlags(cmd *cobra.Command) *pflag.FlagSet {
	inherited := map[string]struct{}{}
	cmd.InheritedFlags().VisitAll(func(f *pflag.Flag) {
		inherited[f.Name] = struct{}{}
	})
	local := pflag.NewFlagSet(cmd.Name(), pflag.ContinueOnError)
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if _, skip := inherited[f.Name]; skip {
			return
		}
		local.AddFlag(f)
	})
	return local
}

func printFlagSection(out io.Writer, title string, flags *pflag.FlagSet) {
	if flags == nil || !flags.HasAvailableFlags() {
		return
	}
	fmt.Fprintf(out, "\n%s:\n", title)
	flags.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		name := "--" + f.Name
		if f.Shorthand != "" {
			name = "-" + f.Shorthand + ", --" + f.Name
		}
		usage := strings.Join(strings.Fields(f.Usage), " ")
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "[]" {
			usage += " (default " + f.DefValue + ")"
		}
		fmt.Fprintf(out, "  %-28s %s\n", name, usage)
	})
}

func rewriteExample(cmd *cobra.Command) string {
	example := strings.TrimSpace(cmd.Example)
	if example == "" {
		return ""
	}
	path := cmd.CommandPath()
	root := cmd.Root().Name()
	withoutRoot := strings.TrimPrefix(path, root+" ")
	var b strings.Builder
	for i, line := range strings.Split(example, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		trimmed := strings.TrimLeft(line, " \t")
		indent := line[:len(line)-len(trimmed)]
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			b.WriteString(line)
		case trimmed == path || strings.HasPrefix(trimmed, path+" "):
			b.WriteString(line)
		case withoutRoot != path && (trimmed == withoutRoot || strings.HasPrefix(trimmed, withoutRoot+" ")):
			b.WriteString(indent + root + " " + trimmed)
		default:
			b.WriteString(line)
		}
	}
	return rewriteHelpText(cmd, b.String())
}

func rewriteHelpText(cmd *cobra.Command, text string) string {
	var b strings.Builder
	for i, line := range strings.Split(text, "\n") {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(rewriteCommandLine(cmd, line))
	}
	return b.String()
}

func rewriteCommandLine(cmd *cobra.Command, line string) string {
	if cmd.Root().Name() != "nullify" {
		return line
	}
	parts := splitKeep(line, "|")
	for i, part := range parts {
		if part == "|" {
			continue
		}
		parts[i] = rewriteAndSegments(cmd, part)
	}
	return strings.Join(parts, "")
}

func rewriteAndSegments(cmd *cobra.Command, line string) string {
	parts := splitKeep(line, "&&")
	for i, part := range parts {
		if part == "&&" {
			continue
		}
		parts[i] = rewriteSegment(cmd, part)
	}
	return strings.Join(parts, "")
}

func rewriteSegment(cmd *cobra.Command, segment string) string {
	trimmed := strings.TrimLeft(segment, " \t")
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return segment
	}
	indent := segment[:len(segment)-len(trimmed)]
	if indent == "" {
		return segment
	}
	if trimmed == "nullify" || strings.HasPrefix(trimmed, "nullify ") {
		return segment
	}
	name, _, _ := strings.Cut(trimmed, " ")
	if !rootHasCommand(cmd.Root(), name) {
		return segment
	}
	return indent + "nullify " + trimmed
}

func rootHasCommand(root *cobra.Command, name string) bool {
	for _, child := range root.Commands() {
		if child.Name() == name || child.HasAlias(name) {
			return true
		}
	}
	return false
}

func splitKeep(text, sep string) []string {
	var parts []string
	for {
		i := strings.Index(text, sep)
		if i < 0 {
			return append(parts, text)
		}
		parts = append(parts, text[:i], sep)
		text = text[i+len(sep):]
	}
}

func installHelpTopics(root *cobra.Command) {
	root.InitDefaultHelpCmd()
	var help *cobra.Command
	for _, child := range root.Commands() {
		if child.Name() == "help" {
			help = child
			break
		}
	}
	if help == nil {
		return
	}
	help.Short = "Help about any command or topic"
	help.SilenceUsage = true
	help.SilenceErrors = true
	help.ValidArgsFunction = func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		names := make([]string, 0, len(helpTopics)+len(root.Commands()))
		for name := range helpTopics {
			names = append(names, name)
		}
		for _, child := range root.Commands() {
			if child.IsAvailableCommand() {
				names = append(names, child.Name())
			}
		}
		return names, cobra.ShellCompDirectiveNoFileComp
	}
	help.Run = nil
	help.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return root.Help()
		}
		if len(args) == 1 {
			if text, ok := helpTopics[args[0]]; ok {
				fmt.Fprintln(cmd.OutOrStdout(), strings.TrimSpace(text))
				return nil
			}
		}
		target, rest, err := root.Find(args)
		if err != nil || (target == root && len(args) > 0) || len(rest) > 0 {
			fmt.Fprintf(cmd.ErrOrStderr(), "Unknown help topic %q.\n", strings.Join(args, " "))
			fmt.Fprintln(cmd.ErrOrStderr(), "Run 'nullify help' for commands, or 'nullify help completion' for tab completion.")
			return fmt.Errorf("unknown help topic %q", strings.Join(args, " "))
		}
		return target.Help()
	}
}

func walkCommands(cmd *cobra.Command, fn func(*cobra.Command)) {
	fn(cmd)
	for _, child := range cmd.Commands() {
		walkCommands(child, fn)
	}
}

var emptyPublicFlagUsages = map[string]string{
	"account-id":       "Filter by account ID",
	"branch":           "Filter by branch",
	"commit-sha":       "Filter by commit SHA",
	"cursor":           "Pagination cursor from a previous response",
	"ecosystem":        "Filter by ecosystem",
	"file-owner-name":  "Filter by file owner",
	"finding-id":       "Filter by finding ID",
	"finding-type":     "Filter by finding type (sast, sca_dependencies)",
	"from":             "Filter from this time",
	"from-time":        "Filter from this time",
	"limit":            "Maximum number of results to return",
	"name":             "Filter by name",
	"next-token":       "Pagination token from a previous response",
	"offset":           "Result offset",
	"package":          "Filter by package",
	"page":             "Page number",
	"page-size":        "Number of results per page",
	"pagination-token": "Pagination token from a previous response",
	"project-id":       "Filter by project ID",
	"provider":         "Filter by provider",
	"q":                "Search text",
	"region":           "Filter by region",
	"repo-id":          "Filter by repository ID",
	"repository-id":    "Filter by repository ID",
	"repository-ids":   "Filter by repository IDs",
	"search":           "Search text",
	"secret-type":      "Filter by secret type",
	"since":            "Filter from this time",
	"sort":             "Sort order",
	"sort-by":          "Field to sort by",
	"status":           "Filter by status",
	"sub-type":         "Filter by subtype",
	"until":            "Filter until this time",
	"workflow":         "Filter by workflow",
}

var booleanPublicFlagNames = map[string]struct{}{
	"accounts-only": {}, "active": {}, "child-counts": {}, "direct": {},
	"dry-run": {}, "gcp-admission": {}, "global": {}, "internet-reachable": {},
	"invalid-only": {}, "public-facing": {}, "source-owner-only": {},
	"verbose": {}, "versions-only": {},
}

func registerPublicCompletions(cmd *cobra.Command) {
	fillPublicFlagUsage(cmd)
	fillEmptyPublicFlagUsage(cmd)
	if declaredFlag(cmd, "output") != nil {
		_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
			[]string{"table", "json", "yaml", "sarif"}, cobra.ShellCompDirectiveNoFileComp))
	}
	if declaredFlag(cmd, "ca-bundle") != nil {
		_ = cmd.RegisterFlagCompletionFunc("ca-bundle", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		})
	}
	if declaredFlag(cmd, "data-file") != nil {
		_ = cmd.RegisterFlagCompletionFunc("data-file", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		})
	}
	if flag := declaredFlag(cmd, "severity"); flag != nil {
		_ = cmd.RegisterFlagCompletionFunc("severity", cobra.FixedCompletions(
			publicSeverityValues(cmd, flag.Usage), cobra.ShellCompDirectiveNoFileComp))
	}
	if flag := declaredFlag(cmd, "priority"); flag != nil {
		_ = cmd.RegisterFlagCompletionFunc("priority", cobra.FixedCompletions(
			publicPriorityValues(cmd, flag.Usage), cobra.ShellCompDirectiveNoFileComp))
	}
	if flag := declaredFlag(cmd, "priority-label"); flag != nil {
		_ = cmd.RegisterFlagCompletionFunc("priority-label", cobra.FixedCompletions(
			publicPriorityValues(cmd, flag.Usage), cobra.ShellCompDirectiveNoFileComp))
	}
	if declaredFlag(cmd, "org") != nil {
		_ = cmd.RegisterFlagCompletionFunc("org", completePublicOrgs)
	}
	registerPublicUsageLists(cmd)
	if flag := declaredFlag(cmd, "mode"); flag != nil {
		if values := publicModeValues(flag.Usage); len(values) > 0 {
			_ = cmd.RegisterFlagCompletionFunc("mode", cobra.FixedCompletions(values, cobra.ShellCompDirectiveNoFileComp))
		}
	}
}

func publicModeValues(usage string) []string {
	switch {
	case strings.Contains(usage, "Persona mode"):
		return []string{"dev", "sec", "workforce"}
	case strings.Contains(usage, "coding or security"):
		return []string{"coding", "security"}
	default:
		return nil
	}
}

func fillPublicFlagUsage(cmd *cobra.Command) {
	if flag := declaredFlag(cmd, "severity"); flag != nil && strings.TrimSpace(flag.Usage) == "" {
		flag.Usage = "Filter by severity (CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, NONE, UNKNOWN)"
	}
	if flag := declaredFlag(cmd, "priority-label"); flag != nil && strings.TrimSpace(flag.Usage) == "" {
		flag.Usage = "Filter by priority (URGENT, IMPORTANT, MEDIUM, INFORMATIONAL, LOW, NEGLIGIBLE, FALSE_POSITIVE)"
	}
	flag := declaredFlag(cmd, "priority")
	if flag == nil {
		return
	}
	if publicMemoryPriority(cmd, flag.Usage) {
		if !strings.Contains(flag.Usage, "CRITICAL") {
			usage := strings.TrimSpace(flag.Usage)
			if usage == "" {
				usage = "Filter by priority"
			}
			flag.Usage = usage + " (CRITICAL, HIGH, MEDIUM, LOW, INFO)"
		}
		return
	}
	if strings.TrimSpace(flag.Usage) == "" {
		flag.Usage = "Filter by priority (URGENT, IMPORTANT, MEDIUM, INFORMATIONAL, LOW, NEGLIGIBLE, FALSE_POSITIVE)"
	}
}

func fillEmptyPublicFlagUsage(cmd *cobra.Command) {
	visit := func(flag *pflag.Flag) {
		if flag == nil || declaredFlag(cmd, flag.Name) != flag || strings.TrimSpace(flag.Usage) != "" {
			return
		}
		flag.Usage = emptyPublicFlagUsage(flag.Name)
	}
	cmd.PersistentFlags().VisitAll(visit)
	cmd.Flags().VisitAll(visit)
}

func emptyPublicFlagUsage(name string) string {
	if usage, ok := emptyPublicFlagUsages[name]; ok {
		return usage
	}
	if booleanPublicFlag(name) {
		return "true or false (true, false)"
	}
	return strings.ReplaceAll(name, "-", " ")
}

func booleanPublicFlag(name string) bool {
	if _, ok := booleanPublicFlagNames[name]; ok {
		return true
	}
	return strings.HasPrefix(name, "is-") || strings.HasPrefix(name, "has-") || strings.HasPrefix(name, "include-") || strings.HasSuffix(name, "-only")
}

func publicPriorityValues(cmd *cobra.Command, usage string) []string {
	if publicMemoryPriority(cmd, usage) {
		return []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	}
	if found := labelsInUsage(usage, []string{"URGENT", "IMPORTANT", "MEDIUM", "INFORMATIONAL", "LOW", "NEGLIGIBLE", "FALSE_POSITIVE"}); len(found) > 0 {
		return found
	}
	if found := labelsInUsage(usage, []string{"urgent", "important", "medium", "informational", "low", "negligible", "false_positive"}); len(found) > 0 {
		return found
	}
	return []string{"URGENT", "IMPORTANT", "MEDIUM", "INFORMATIONAL", "LOW", "NEGLIGIBLE", "FALSE_POSITIVE"}
}

func publicMemoryPriority(cmd *cobra.Command, usage string) bool {
	if strings.Contains(strings.ToLower(usage), "priority level") {
		return true
	}
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == "list-memories" {
			return true
		}
	}
	return false
}

func registerPublicUsageLists(cmd *cobra.Command) {
	seen := map[string]struct{}{}
	visit := func(flag *pflag.Flag) {
		if flag == nil || declaredFlag(cmd, flag.Name) != flag {
			return
		}
		if _, dup := seen[flag.Name]; dup {
			return
		}
		seen[flag.Name] = struct{}{}
		switch flag.Value.Type() {
		case "string", "stringSlice", "stringArray":
		default:
			return
		}
		switch flag.Name {
		case "output", "severity", "priority", "priority-label", "org", "ca-bundle":
			return
		}
		values := publicValuesFromUsage(flag.Usage)
		if len(values) == 0 {
			return
		}
		_ = cmd.RegisterFlagCompletionFunc(flag.Name, cobra.FixedCompletions(values, cobra.ShellCompDirectiveNoFileComp))
	}
	cmd.PersistentFlags().VisitAll(visit)
	cmd.Flags().VisitAll(visit)
}

func publicValuesFromUsage(usage string) []string {
	start := strings.LastIndex(usage, "(")
	end := strings.LastIndex(usage, ")")
	if start < 0 || end <= start+1 {
		return nil
	}
	inner := usage[start+1 : end]
	if !strings.Contains(inner, ",") {
		return nil
	}
	var values []string
	for _, part := range strings.Split(inner, ",") {
		part = strings.TrimSpace(strings.Trim(part, `"'`))
		if part == "" || strings.ContainsAny(part, " \t") {
			return nil
		}
		values = append(values, part)
	}
	if len(values) < 2 {
		return nil
	}
	return values
}

func completePublicOrgs(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	seen := map[string]struct{}{}
	add := func(value string) {
		if value = strings.TrimSpace(value); value != "" {
			seen[value] = struct{}{}
		}
	}

	var hosts map[string]struct {
		Org *struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"org"`
	}
	if data, err := os.ReadFile(filepath.Join(home, ".nullify", "hosts.json")); err == nil {
		_ = json.Unmarshal(data, &hosts)
		for _, host := range hosts {
			if host.Org != nil {
				add(host.Org.Name)
				add(host.Org.ID)
			}
		}
	}

	var creds map[string]struct {
		Installation    string            `json:"installation"`
		QueryParameters map[string]string `json:"query_parameters"`
	}
	if data, err := os.ReadFile(filepath.Join(home, ".nullify", "credentials.json")); err == nil {
		_ = json.Unmarshal(data, &creds)
		for _, cred := range creds {
			add(cred.Installation)
			for _, key := range []string{"githubOwnerId", "azureOrganizationId", "bitbucketWorkspaceId", "gitlabGroupId"} {
				add(cred.QueryParameters[key])
			}
		}
	}

	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out, cobra.ShellCompDirectiveNoFileComp
}

func publicSeverityValues(cmd *cobra.Command, usage string) []string {
	if strings.Contains(strings.ToLower(usage), "upper case") {
		return []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "NONE", "UNKNOWN"}
	}
	if found := labelsInUsage(usage, []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "NONE", "UNKNOWN"}); len(found) > 0 {
		return found
	}
	if found := labelsInUsage(usage, []string{"critical", "high", "medium", "low", "informational"}); len(found) > 0 {
		return found
	}
	if underAPI(cmd) || usage == "" {
		return []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "NONE", "UNKNOWN"}
	}
	return []string{"critical", "high", "medium", "low", "informational"}
}

func underAPI(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		if c.Name() == "api" {
			return true
		}
	}
	return false
}

func labelsInUsage(usage string, known []string) []string {
	var found []string
	for _, value := range known {
		if containsLabel(usage, value) {
			found = append(found, value)
		}
	}
	return found
}

func containsLabel(usage, label string) bool {
	for start := 0; start <= len(usage)-len(label); start++ {
		if usage[start:start+len(label)] != label {
			continue
		}
		if start > 0 && labelChar(usage[start-1]) {
			continue
		}
		end := start + len(label)
		if end < len(usage) && labelChar(usage[end]) {
			continue
		}
		return true
	}
	return false
}

func labelChar(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_'
}

func declaredFlag(cmd *cobra.Command, name string) *pflag.Flag {
	if flag := cmd.PersistentFlags().Lookup(name); flag != nil {
		return flag
	}
	flag := cmd.Flags().Lookup(name)
	if flag == nil {
		return nil
	}
	for parent := cmd.Parent(); parent != nil; parent = parent.Parent() {
		if parent.PersistentFlags().Lookup(name) == flag {
			return nil
		}
	}
	return flag
}
