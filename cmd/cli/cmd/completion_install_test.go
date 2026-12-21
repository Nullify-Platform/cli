package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCompletionInstallZshLoadsFromZshrc(t *testing.T) {
	resetRootCommand(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZDOTDIR", "")
	require.NoError(t, os.WriteFile(filepath.Join(home, ".zshrc"), []byte("autoload -Uz compinit\ncompinit\n"), 0o644))

	rootCmd.SetArgs([]string{"completion", "install", "zsh"})
	require.NoError(t, rootCmd.Execute())

	script, err := os.ReadFile(filepath.Join(home, ".zsh/completions/_nullify"))
	require.NoError(t, err)
	require.Contains(t, string(script), "#compdef nullify")

	rc, err := os.ReadFile(filepath.Join(home, ".zshrc"))
	require.NoError(t, err)
	require.Contains(t, string(rc), `fpath=("$HOME/.zsh/completions" $fpath)`)
	require.Less(t, strings.Index(string(rc), ".zsh/completions"), strings.Index(string(rc), "compinit"))
}

func TestCompletionInstallBashLoadsFromALoginShell(t *testing.T) {
	resetRootCommand(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	rootCmd.SetArgs([]string{"completion", "install", "bash"})
	require.NoError(t, rootCmd.Execute())

	script, err := os.ReadFile(filepath.Join(home, ".local/share/bash-completion/completions/nullify"))
	require.NoError(t, err)
	require.Contains(t, string(script), "_get_comp_words_by_ref")
	rc, err := os.ReadFile(filepath.Join(home, ".bashrc"))
	require.NoError(t, err)
	require.Contains(t, string(rc), ".local/share/bash-completion/completions/nullify")
	profile, err := os.ReadFile(filepath.Join(home, ".bash_profile"))
	require.NoError(t, err)
	require.Contains(t, string(profile), `. "$HOME/.bashrc"`)
}

func TestCompletionBashDefinesHelpersWhenBashCompletionIsMissing(t *testing.T) {
	resetRootCommand(t)
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"completion", "bash"})
	require.NoError(t, rootCmd.Execute())
	require.Contains(t, out.String(), "_get_comp_words_by_ref")
	require.Contains(t, out.String(), "_filedir")
	require.Contains(t, out.String(), `compgen -f -X "!*.${ext}"`)
}

func TestEnsureZshrcAddsFpathWhenAnotherCompletionDirExists(t *testing.T) {
	home := t.TempDir()
	t.Setenv("ZDOTDIR", "")
	require.NoError(t, os.WriteFile(filepath.Join(home, ".zshrc"), []byte("# other tools may use ~/.zsh/completions\nautoload -Uz compinit\ncompinit\n"), 0o644))

	require.NoError(t, ensureZshrc(home))
	rc, err := os.ReadFile(filepath.Join(home, ".zshrc"))
	require.NoError(t, err)
	require.Contains(t, string(rc), `fpath=("$HOME/.zsh/completions" $fpath)`)
}

func TestEnsureZshrcWritesStartupToZdotdir(t *testing.T) {
	home := t.TempDir()
	zdot := t.TempDir()
	t.Setenv("ZDOTDIR", zdot)
	require.NoError(t, os.WriteFile(filepath.Join(zdot, ".zshrc"), []byte("autoload -Uz compinit\ncompinit\n"), 0o644))

	require.NoError(t, ensureZshrc(home))
	rc, err := os.ReadFile(filepath.Join(zdot, ".zshrc"))
	require.NoError(t, err)
	require.Contains(t, string(rc), `fpath=("$HOME/.zsh/completions" $fpath)`)
	_, err = os.Stat(filepath.Join(home, ".zshrc"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestWriteStartupKeepsASymlinkedStartupFile(t *testing.T) {
	home := t.TempDir()
	target := filepath.Join(home, "dotfiles-zshrc")
	link := filepath.Join(home, ".zshrc")
	require.NoError(t, os.WriteFile(target, []byte("export EDITOR=vim\n"), 0o644))
	require.NoError(t, os.Symlink(target, link))

	require.NoError(t, writeStartup(link, "export EDITOR=vim\n# nullify completion\n"))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(got), "# nullify completion")
}
