package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

const bashHelpers = `# Nullify bash completion helpers. Used when bash-completion is not loaded.
if ! declare -F _get_comp_words_by_ref >/dev/null 2>&1; then
_get_comp_words_by_ref()
{
	if [ "${1-}" = "-n" ]; then
		shift 2
	fi
	local cur_=${COMP_WORDS[COMP_CWORD]}
	local prev_=""
	if [ "$COMP_CWORD" -gt 0 ]; then
		prev_=${COMP_WORDS[COMP_CWORD-1]}
	fi
	while [ $# -gt 0 ]; do
		case "$1" in
		cur) cur=$cur_ ;;
		prev) prev=$prev_ ;;
		words) words=("${COMP_WORDS[@]}") ;;
		cword) cword=$COMP_CWORD ;;
		esac
		shift
	done
}
fi

if ! declare -F _filedir >/dev/null 2>&1; then
_filedir()
{
	local IFS=$'\n'
	local filter=${1-}
	if [ "$filter" = "-d" ]; then
		COMPREPLY+=( $(compgen -d -- "${cur}") )
		return
	fi
	if [ -n "$filter" ]; then
		filter=${filter%|}
		local ext
		local oldIFS=$IFS
		IFS='|'
		for ext in $filter; do
			[ -n "$ext" ] || continue
			COMPREPLY+=( $(compgen -f -X "!*.${ext}" -- "${cur}") )
		done
		IFS=$oldIFS
		COMPREPLY+=( $(compgen -d -- "${cur}") )
		return
	fi
	COMPREPLY+=( $(compgen -f -- "${cur}") )
	COMPREPLY+=( $(compgen -d -- "${cur}") )
}
fi

`

func writeBashCompletion(w io.Writer, root *cobra.Command) error {
	if _, err := io.WriteString(w, bashHelpers); err != nil {
		return err
	}
	return root.GenBashCompletionV2(w, true)
}

var completionCmd = &cobra.Command{
	Use:   "completion [bash|zsh|fish|powershell]",
	Short: "Generate or install shell completion",
	Long: `Install tab completion, or print a completion script.

Install for the current user:
  nullify completion install

Print a script:
  nullify completion zsh
  nullify completion bash
  nullify completion fish
  nullify completion powershell
`,
	DisableFlagsInUseLine: true,
	ValidArgs:             []string{"bash", "zsh", "fish", "powershell"},
	Args:                  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		switch args[0] {
		case "bash":
			return writeBashCompletion(cmd.OutOrStdout(), rootCmd)
		case "zsh":
			return rootCmd.GenZshCompletion(cmd.OutOrStdout())
		case "fish":
			return rootCmd.GenFishCompletion(cmd.OutOrStdout(), true)
		case "powershell":
			return rootCmd.GenPowerShellCompletionWithDesc(cmd.OutOrStdout())
		default:
			return fmt.Errorf("unknown shell %q: choose bash, zsh, fish, or powershell", args[0])
		}
	},
}

func init() {
	completionCmd.AddCommand(completionInstallCmd)
	rootCmd.AddCommand(completionCmd)
}

var completionInstallCmd = &cobra.Command{
	Use:   "install [bash|zsh|fish]",
	Short: "Install tab completion for the current user",
	Long: `Detect the active shell and write the completion script to a user path.

If no argument is given, the shell is detected from $SHELL.

  bash    ~/.local/share/bash-completion/completions/nullify
  zsh     ~/.zsh/completions/_nullify
  fish    ~/.config/fish/completions/nullify.fish

Zsh and bash also get a startup line so the next shell loads completion.
PowerShell is not auto-installed. Run 'nullify completion powershell' and
follow the printed instructions.`,
	Args:      cobra.MaximumNArgs(1),
	ValidArgs: []string{"bash", "zsh", "fish"},
	RunE:      runCompletionInstall,
}

func runCompletionInstall(cmd *cobra.Command, args []string) error {
	shell := detectCompletionShell()
	if len(args) == 1 {
		shell = args[0]
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	switch shell {
	case "bash":
		path := filepath.Join(home, ".local/share/bash-completion/completions/nullify")
		if err := writeCompletionFile(path, func(f *os.File) error {
			return writeBashCompletion(f, rootCmd)
		}); err != nil {
			return err
		}
		if err := ensureBashrc(home); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Installed bash completion: %s\n", path)
		fmt.Fprintln(cmd.OutOrStdout(), "Open a new shell, or run: source "+path)
		return nil
	case "zsh":
		path := filepath.Join(home, ".zsh/completions/_nullify")
		if err := writeCompletionFile(path, func(f *os.File) error {
			return rootCmd.GenZshCompletion(f)
		}); err != nil {
			return err
		}
		if err := ensureZshrc(home); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Installed zsh completion: %s\n", path)
		fmt.Fprintln(cmd.OutOrStdout(), "Open a new shell to use Tab completion.")
		return nil
	case "fish":
		path := filepath.Join(home, ".config/fish/completions/nullify.fish")
		if err := writeCompletionFile(path, func(f *os.File) error {
			return rootCmd.GenFishCompletion(f, true)
		}); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Installed fish completion: %s\n", path)
		return nil
	default:
		return fmt.Errorf("could not auto-detect shell from $SHELL=%q; pass one of: bash, zsh, fish", os.Getenv("SHELL"))
	}
}

func detectCompletionShell() string {
	base := filepath.Base(os.Getenv("SHELL"))
	switch {
	case strings.HasPrefix(base, "bash"):
		return "bash"
	case strings.HasPrefix(base, "zsh"):
		return "zsh"
	case strings.HasPrefix(base, "fish"):
		return "fish"
	}
	return ""
}

func writeCompletionFile(path string, gen func(*os.File) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	return gen(f)
}

func zshStartupPath(home string) string {
	if dir := strings.TrimSpace(os.Getenv("ZDOTDIR")); dir != "" {
		return filepath.Join(dir, ".zshrc")
	}
	return filepath.Join(home, ".zshrc")
}

func ensureZshrc(home string) error {
	path := zshStartupPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	text := string(data)
	if strings.Contains(text, "# nullify completion") || strings.Contains(text, `fpath=("$HOME/.zsh/completions"`) {
		return nil
	}
	block := "# nullify completion\nfpath=(\"$HOME/.zsh/completions\" $fpath)\n"
	if strings.TrimSpace(text) == "" {
		text = block + "autoload -Uz compinit && compinit\n"
	} else {
		text = insertBeforeCompinit(text, block)
	}
	return writeStartup(path, text)
}

func insertBeforeCompinit(text, block string) string {
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.Contains(trim, "compinit") {
			return strings.Join(lines[:i], "") + block + strings.Join(lines[i:], "")
		}
	}
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + block + "autoload -Uz compinit && compinit\n"
}

func ensureBashrc(home string) error {
	line := "# nullify completion\n[ -f \"$HOME/.local/share/bash-completion/completions/nullify\" ] && . \"$HOME/.local/share/bash-completion/completions/nullify\"\n"
	bashrc := filepath.Join(home, ".bashrc")
	profile := filepath.Join(home, ".bash_profile")
	if err := appendStartup(bashrc, line, "# nullify completion", true); err != nil {
		return err
	}
	if _, err := os.Stat(profile); err == nil {
		return appendStartup(profile, line, "# nullify completion", false)
	} else if !os.IsNotExist(err) {
		return err
	}
	login := filepath.Join(home, ".bash_login")
	if _, err := os.Stat(login); err == nil {
		return appendStartup(login, line, "# nullify completion", false)
	} else if !os.IsNotExist(err) {
		return err
	}
	source := ""
	if _, err := os.Stat(filepath.Join(home, ".profile")); err == nil {
		source += "[ -f \"$HOME/.profile\" ] && . \"$HOME/.profile\"\n"
	} else if !os.IsNotExist(err) {
		return err
	}
	source += "[ -f \"$HOME/.bashrc\" ] && . \"$HOME/.bashrc\"\n"
	return writeStartup(profile, "# nullify completion\n"+source)
}

func appendStartup(path, line, marker string, create bool) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if !create {
			return nil
		}
		return writeStartup(path, line)
	}
	if err != nil {
		return err
	}
	if strings.Contains(string(data), marker) {
		return nil
	}
	text := string(data)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return writeStartup(path, text+line)
}

func writeStartup(path, text string) error {
	target, err := startupTarget(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(target); err == nil {
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".nullify-startup-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(text); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}

func startupTarget(path string) (string, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	return filepath.EvalSymlinks(path)
}
