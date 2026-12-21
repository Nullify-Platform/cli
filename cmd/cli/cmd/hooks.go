package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/hooks"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/spf13/cobra"
)

var (
	// errForeignHook is returned when a git hook exists that is not a shell script, so Nullify cannot add to it.
	errForeignHook = errors.New("a git hook that Nullify cannot add to already exists")
	// errNotConfirmed is returned when the user did not confirm the change.
	errNotConfirmed = errors.New("nothing was changed")
	// errNotGitRepository is returned when the working folder is not in a git repository.
	errNotGitRepository = errors.New("not in a git repository")
)

// gitHook is one git hook that 'nullify hooks install' manages.
type gitHook struct {
	name   string
	script string
}

const preCommitScript = `if command -v nullify >/dev/null 2>&1; then
  nullify git check-commit --hook || exit $?
else
  echo "nullify: the Nullify CLI is not on PATH, so the staged changes were not checked. Install it, or run 'nullify hooks uninstall'." >&2
  exit 1
fi`

const commitMsgScript = `if command -v nullify >/dev/null 2>&1; then
  nullify git check-commit --hook --commit-msg "$1" || exit $?
else
  echo "nullify: the Nullify CLI is not on PATH, so the commit message was not checked. Install it, or run 'nullify hooks uninstall'." >&2
  exit 1
fi`

const prePushCoreScript = `nullify_refs=$(mktemp "${TMPDIR:-/tmp}/nullify-refs.XXXXXXXX") || exit 1
trap 'rm -f -- "$nullify_refs"' EXIT
trap 'exit 1' HUP INT TERM
cat >"$nullify_refs" || exit 1
{ printf '%s\000' "$2" && cat "$nullify_refs" && printf '\000'; } | nullify git check-push --hook || exit 1
exec <"$nullify_refs" || exit 1
rm -f -- "$nullify_refs" || exit 1
trap - EXIT HUP INT TERM
unset nullify_refs`

const prePushScript = `if command -v nullify >/dev/null 2>&1; then
` + prePushCoreScript + `
else
  echo "nullify: the Nullify CLI is not on PATH, so the outgoing push was not checked. Install it, or run 'nullify hooks uninstall'." >&2
  exit 1
fi`

var (
	preCommitHook = gitHook{name: "pre-commit", script: preCommitScript}
	commitMsgHook = gitHook{name: "commit-msg", script: commitMsgScript}
	prePushHook   = gitHook{name: "pre-push", script: prePushScript}
)

func (h gitHook) begin() string { return "# >>> nullify " + h.name + " >>>" }
func (h gitHook) end() string   { return "# <<< nullify " + h.name + " <<<" }

// block is the marked block that Nullify owns in the hook file.
func (h gitHook) block() string {
	if h.name == "pre-push" && managedPush() {
		if self, err := os.Executable(); err == nil {
			h.script = strings.Replace(prePushCoreScript, "nullify git check-push --hook", shellPath(filepath.ToSlash(self))+" git check-push --hook", 1)
		} else {
			h.script = "echo 'Cannot locate the managed Nullify CLI.' >&2; exit 1"
		}
	}
	return h.begin() + "\n# Added by 'nullify hooks install'. Remove it with 'nullify hooks uninstall'.\n" + h.script + "\n" + h.end() + "\n"
}

// shellShebang matches the first line of a POSIX shell script.
var shellShebang = regexp.MustCompile(`^#!\s*(/usr/bin/env\s+)?(/[\w/.-]*/)?(sh|bash|dash|zsh|ksh)(\s|$)`)

// hookPlan is the change to one hook file.
type hookPlan struct {
	hook    gitHook
	path    string
	action  string // "create", "add to the existing hook", "update", "up to date"
	content string // the new file content; "" when nothing changes
}

var hooksFlags struct {
	preCommit bool
	commitMsg bool
	prePush   bool
	yes       bool
}

var hooksCmd = &cobra.Command{
	Use:   "hooks",
	Short: "Git hooks that check changes before you commit or push, and approval of project hooks",
}

var hooksInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Add Nullify checks to the git hooks of this repository",
	Long: `Adds Nullify checks to the git hooks of this repository, in the hooks folder that git uses (core.hooksPath
is respected). The pre-commit hook checks staged changes against your workspace Git firewall policy ('nullify git check-commit --hook').
The commit-msg hook checks commit messages ('nullify git check-commit --hook --commit-msg "$1"'). The pre-push hook checks outgoing
pushes against your workspace Git firewall policy (falling back to 'nullify review' when no policy is configured). With no flag, it adds the pre-commit hook.

Nullify writes a marked block. An existing shell hook keeps its content and runs after the block. Nullify does not
change a hook that is not a shell script. Running it again updates the block.`,
	Example: `  nullify hooks install
  nullify hooks install --pre-commit --pre-push --yes`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		dir, err := gitHooksDir(cmd.Context())
		if err != nil {
			return usageError("%w", err)
		}
		var plans []hookPlan
		for _, h := range selectedHooks() {
			p, err := planInstall(dir, h)
			if err != nil {
				return usageError("%w", err)
			}
			plans = append(plans, p)
		}
		return applyHookPlans(cmd, dir, plans)
	},
}

var hooksUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Remove the Nullify blocks from the git hooks of this repository",
	Long:  "Removes only the blocks that 'nullify hooks install' added. The rest of each hook stays.",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		dir, err := gitHooksDir(cmd.Context())
		if err != nil {
			return usageError("%w", err)
		}
		hooks := []gitHook{preCommitHook, commitMsgHook, prePushHook}
		if hooksFlags.preCommit || hooksFlags.commitMsg || hooksFlags.prePush {
			hooks = selectedHooks()
		}
		for _, h := range hooks {
			if managedSettings.Present() && slices.Contains(managedSettings.RequiredGuardrails.GitHooks, h.name) {
				return usageError("%w", managedSettings.Locked("requiredGuardrails.gitHooks"))
			}
		}
		for _, h := range hooks {
			path := filepath.Join(dir, h.name)
			removed, deleted, err := uninstallHook(path, h)
			switch {
			case err != nil:
				return err
			case deleted:
				fmt.Fprintf(cmd.OutOrStdout(), "Removed %s (it held only the Nullify block).\n", path)
			case removed:
				fmt.Fprintf(cmd.OutOrStdout(), "Removed the Nullify block from %s.\n", path)
			default:
				fmt.Fprintf(cmd.OutOrStdout(), "%s has no Nullify block.\n", path)
			}
		}
		return nil
	},
}

var hooksStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the Nullify git hooks and the project hooks of this repository",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		out := cmd.OutOrStdout()
		dir, err := gitHooksDir(cmd.Context())
		if err != nil {
			return usageError("%w", err)
		}
		fmt.Fprintf(out, "Git hooks folder: %s\n", dir)
		for _, h := range []gitHook{preCommitHook, commitMsgHook, prePushHook} {
			fmt.Fprintf(out, "  %s: %s\n", h.name, hookStatus(filepath.Join(dir, h.name), h))
		}
		return printProjectHooks(cmd)
	},
}

var hooksApproveCmd = &cobra.Command{
	Use:   "approve",
	Short: "Review and approve hooks from this project's settings files",
	Long: `Hooks in .nullify/settings.json and .nullify/settings.local.json require approval.
Review each command and the list of project files included in its approval.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		runner, err := loadProjectHooks()
		if err != nil {
			return err
		}
		pending := runner.Pending()
		if len(pending) == 0 {
			fmt.Fprintln(cmd.OutOrStdout(), "No project hooks wait for approval.")
			return nil
		}
		if !stdinIsTTY() {
			return usageError("approving hooks needs a terminal, so that you see each command")
		}
		in := bufio.NewReader(cmd.InOrStdin())
		out := cmd.OutOrStdout()
		for _, h := range pending {
			fmt.Fprintf(out, "\n%s hook (matcher %q) from %q:\n  %s\n", h.Event, h.Matcher, h.File, strconv.Quote(h.Command))
			if err := hooks.CheckCommand(h.Command); err != nil {
				fmt.Fprintf(out, "Not approved: %s, so the terminal may not show the command that runs. Remove them from %q.\n", err, h.File)
				continue
			}
			if h.Changed {
				fmt.Fprintln(out, "You approved this command before. A file that it runs changed since then.")
			}
			if len(h.Pinned) > 0 {
				fmt.Fprintf(out, "The approval covers the content of %s. If it changes, the hook does not run until you approve it again.\n",
					strings.Join(quoteAll(h.Pinned), ", "))
			}
			fmt.Fprintln(out, "Files the command runs can change without a new approval unless they are listed above.")
			ok, err := confirm(in, out, "Approve this command to run in this project? [y/N] ")
			if err != nil {
				return err
			}
			if !ok {
				fmt.Fprintln(out, "Not approved; it will not run.")
				continue
			}
			if err := runner.Approve(h); err != nil {
				return err
			}
			fmt.Fprintln(out, "Approved.")
		}
		return nil
	},
}

func init() {
	for _, c := range []*cobra.Command{hooksInstallCmd, hooksUninstallCmd} {
		c.Flags().BoolVar(&hooksFlags.preCommit, "pre-commit", false, "The pre-commit hook: scan the staged changes for secrets")
		c.Flags().BoolVar(&hooksFlags.commitMsg, "commit-msg", false, "The commit-msg hook: check the commit message against Git firewall policy")
		c.Flags().BoolVar(&hooksFlags.prePush, "pre-push", false, "The pre-push hook: review the commits you push")
	}
	hooksInstallCmd.Flags().BoolVar(&hooksFlags.yes, "yes", false, "Write the hooks without asking")
	hooksCmd.AddCommand(hooksInstallCmd, hooksUninstallCmd, hooksStatusCmd, hooksApproveCmd)
	rootCmd.AddCommand(hooksCmd)
}

func selectedHooks() []gitHook {
	var out []gitHook
	if hooksFlags.preCommit || (!hooksFlags.commitMsg && !hooksFlags.prePush) {
		out = append(out, preCommitHook)
	}
	if hooksFlags.commitMsg {
		out = append(out, commitMsgHook)
	}
	if hooksFlags.prePush {
		out = append(out, prePushHook)
	}
	return out
}

// gitHooksDir returns the folder that git runs hooks from, with core.hooksPath applied. It returns
// errNotGitRepository outside a git repository.
func gitHooksDir(ctx context.Context) (string, error) {
	return gitRevParse(ctx, "--path-format=absolute", "--git-path", "hooks")
}

// gitRevParse runs git rev-parse with args in the working folder and returns its output without the final newline.
// It returns errNotGitRepository outside a git repository.
func gitRevParse(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	bin, err := checkedGitBinary()
	if err != nil {
		bin = "git"
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"rev-parse"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	detail := strings.TrimSpace(stderr.String())
	switch {
	case err != nil && strings.Contains(detail, "not a git repository"):
		return "", errNotGitRepository
	case err != nil && detail != "":
		return "", fmt.Errorf("git rev-parse: %s: %w", detail, err)
	case err != nil:
		return "", fmt.Errorf("git rev-parse: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// planInstall returns the change that installs h in dir.
func planInstall(dir string, h gitHook) (hookPlan, error) {
	path := filepath.Join(dir, h.name)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return hookPlan{hook: h, path: path, action: "create", content: "#!/bin/sh\n" + h.block()}, nil
	}
	if err != nil {
		return hookPlan{}, err
	}
	text := string(data)
	if start, end, ok := findBlock(text, h); ok {
		updated := text[:start] + h.block() + text[end:]
		if updated == text {
			return hookPlan{hook: h, path: path, action: "up to date"}, nil
		}
		return hookPlan{hook: h, path: path, action: "update", content: updated}, nil
	}

	first, rest, _ := strings.Cut(text, "\n")
	if !shellShebang.MatchString(first) {
		return hookPlan{}, fmt.Errorf("%w: %s is not a shell script. Add 'nullify git check-commit --hook' (pre-commit), "+
			"'nullify git check-commit --hook --commit-msg \"$1\"' (commit-msg), or 'nullify git check-push --hook' (pre-push) to it yourself", errForeignHook, path)
	}
	return hookPlan{hook: h, path: path, action: "add to the existing hook",
		content: first + "\n" + h.block() + rest}, nil
}

// findBlock returns the byte range of the Nullify block of h in text, with its final newline.
func findBlock(text string, h gitHook) (start, end int, ok bool) {
	start = strings.Index(text, h.begin())
	if start < 0 {
		return 0, 0, false
	}
	e := strings.Index(text[start:], h.end())
	if e < 0 {
		return 0, 0, false
	}
	end = start + e + len(h.end())
	if end < len(text) && text[end] == '\n' {
		end++
	}
	return start, end, true
}

func applyHookPlans(cmd *cobra.Command, dir string, plans []hookPlan) error {
	out := cmd.OutOrStdout()
	changes := 0
	for _, p := range plans {
		if p.content == "" {
			fmt.Fprintf(out, "%s: %s is up to date.\n", p.hook.name, p.path)
			continue
		}
		changes++
		fmt.Fprintf(out, "%s: %s %s with this block:\n%s\n", p.hook.name, p.action, p.path, indent(p.hook.block()))
	}
	if changes == 0 {
		return nil
	}
	inside, root, err := hooksDirInWorkTree(cmd.Context(), dir)
	if err != nil {
		return err
	}
	if inside {
		fmt.Fprintf(out, "The hooks folder is inside the repository (%s), so this change can be committed and shared.\n", root)
	}
	if !hooksFlags.yes {
		if !stdinIsTTY() {
			return usageError("%w: run again with --yes to write the hooks", errNotConfirmed)
		}
		ok, err := confirm(bufio.NewReader(cmd.InOrStdin()), out, "Write these hooks? [y/N] ")
		if err != nil {
			return err
		}
		if !ok {
			return usageError("%w", errNotConfirmed)
		}
	}
	for _, p := range plans {
		if p.content == "" {
			continue
		}
		if err := writeHook(p.path, p.content); err != nil {
			return err
		}
		fmt.Fprintf(out, "Wrote %s.\n", p.path)
	}
	return nil
}

// hooksDirInWorkTree reports whether the hooks folder dir is in the work tree of the repository of the working
// folder, outside .git, where a change to a hook can be committed. root is the top of the work tree. A repository
// with no work tree, such as a bare one, has no hooks folder in a work tree.
func hooksDirInWorkTree(ctx context.Context, dir string) (inside bool, root string, err error) {
	inWorkTree, err := gitRevParse(ctx, "--is-inside-work-tree")
	if err != nil || inWorkTree != "true" {
		return false, "", err
	}
	root, err = gitRevParse(ctx, "--show-toplevel")
	if err != nil {
		return false, "", err
	}
	rel, err := filepath.Rel(root, dir)
	inside = err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
		rel != ".git" && !strings.HasPrefix(rel, ".git"+string(filepath.Separator))
	return inside, root, nil
}

// quoteAll returns each string of list in Go quotes.
func quoteAll(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strconv.Quote(s)
	}
	return out
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n    ")
}

// writeHook replaces the hook at path with content. It writes a new temporary file with a random name in the same
// folder and renames it over path, so that it never writes through a symbolic link.
func writeHook(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := fs.FileMode(0o755)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm() | 0o111
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".nullify-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(mode)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// uninstallHook removes the Nullify block of h from the hook at path. deleted is true when the file held nothing
// else and was removed.
func uninstallHook(path string, h gitHook) (removed, deleted bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	text := string(data)
	start, end, ok := findBlock(text, h)
	if !ok {
		return false, false, nil
	}
	rest := text[:start] + text[end:]
	if strings.TrimSpace(rest) == "#!/bin/sh" || strings.TrimSpace(rest) == "" {
		return true, true, os.Remove(path)
	}
	return true, false, writeHook(path, rest)
}

func hookStatus(path string, h gitHook) string {
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "not installed"
	case err != nil:
		return "cannot be read: " + err.Error()
	}
	start, end, ok := findBlock(string(data), h)
	switch {
	case !ok:
		return "not installed (another hook exists)"
	case string(data)[start:end] != h.block():
		return "installed, out of date (run 'nullify hooks install' to update it)"
	}
	return "installed"
}

func loadProjectHooks() (*hooks.Runner, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	st, err := permissions.CheckTrust(home, cwd)
	if err != nil {
		return nil, err
	}
	return hooks.Load(managedHooksConfig(hooks.Config{Home: home, Root: st.Root, Trusted: true}, managedSettings))
}

// managedHooksConfig adds the managed hooks of settings to cfg.
func managedHooksConfig(cfg hooks.Config, settings *managed.Settings) hooks.Config {
	if !settings.Present() {
		return cfg
	}
	cfg.Managed = settings.HooksJSON()
	cfg.ManagedFile = settings.Origin("hooks")
	cfg.ManagedOnly = settings.AllowManagedHooksOnly
	return cfg
}

// installManagedGitHooks adds the git hooks that the managed settings require to the repository of the working
// folder, when they are missing or out of date. An existing shell hook is kept and runs after the Nullify block. It
// returns a line for each hook that it added, and an error for each hook that it could not add. When the hooks
// folder is in the work tree, a change would edit files of the repository, so it changes nothing and returns an
// error that asks the user to run 'nullify hooks install'. Outside a git repository it does nothing.
func installManagedGitHooks(ctx context.Context, settings *managed.Settings) (added []string, errs []error) {
	if !settings.Present() || len(settings.RequiredGuardrails.GitHooks) == 0 {
		return nil, nil
	}
	dir, err := gitHooksDir(ctx)
	if errors.Is(err, errNotGitRepository) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{fmt.Errorf("your organisation requires Nullify git hooks, and the git hooks folder could not be found: %w", err)}
	}
	inside, _, err := hooksDirInWorkTree(ctx, dir)
	if err != nil {
		return nil, []error{fmt.Errorf("your organisation requires Nullify git hooks, and Nullify could not tell whether the hooks folder %s is in the repository: %w", dir, err)}
	}
	for _, h := range []gitHook{preCommitHook, commitMsgHook, prePushHook} {
		if !slices.Contains(settings.RequiredGuardrails.GitHooks, h.name) {
			continue
		}
		plan, err := planInstall(dir, h)
		if err != nil {
			errs = append(errs, fmt.Errorf("your organisation requires the Nullify %s git hook, and it could not be added: %w", h.name, err))
			continue
		}
		if plan.content == "" {
			continue
		}
		if inside {
			errs = append(errs, fmt.Errorf("your organisation requires the Nullify %s git hook. The hooks folder %s is in the repository, "+
				"so Nullify did not change it; run 'nullify hooks install --%s' to add it", h.name, dir, h.name))
			continue
		}
		if err := writeHook(plan.path, plan.content); err != nil {
			errs = append(errs, fmt.Errorf("your organisation requires the Nullify %s git hook, and %s could not be written: %w", h.name, plan.path, err))
			continue
		}
		added = append(added, fmt.Sprintf("Your organisation requires the Nullify %s git hook, so Nullify added it to %s (%s).",
			h.name, plan.path, plan.action))
	}
	return added, errs
}

func printProjectHooks(cmd *cobra.Command) error {
	runner, err := loadProjectHooks()
	if err != nil {
		return err
	}
	list := runner.Hooks()
	if len(list) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "Chat hooks: none")
		return nil
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Chat hooks:")
	for _, h := range list {
		state := "runs"
		if !h.Approved {
			state = "not approved (run 'nullify hooks approve')"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "  %s %q from %s settings: %s — %s\n", h.Event, h.Matcher, h.Source, strconv.Quote(h.Command), state)
	}
	return nil
}

// confirm asks a yes or no question. Only y or yes is yes.
func confirm(in *bufio.Reader, out io.Writer, question string) (bool, error) {
	fmt.Fprint(out, question)
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}
