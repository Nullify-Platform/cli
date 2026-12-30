package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/spf13/cobra"
)

func newDaemonLoginCmd() *cobra.Command {
	var status bool
	cmd := &cobra.Command{
		Use:   "login <claude-code|codex> <name>",
		Short: "Sign in to a named subscription using the provider CLI",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			backend, name := args[0], args[1]
			if !status && (!stdinIsTTY() || !terminal.IsInteractive(os.Stdout) || !terminal.IsInteractive(os.Stderr) || resolvedOutputFormat(cmd, false) != "table") {
				return errors.New("sign-in requires an interactive terminal with table output")
			}
			home, err := providerhome.LoginHome(backend, name, !status)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if status {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
			}
			login := subscriptionLoginCommand(ctx, backend, home, status)
			if !status {
				login.Stdin, login.Stdout, login.Stderr = os.Stdin, os.Stdout, os.Stderr
			}
			if err := login.Run(); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if errors.Is(err, exec.ErrNotFound) {
					return fmt.Errorf("install the %s CLI to sign in", backend)
				}
				return fmt.Errorf("sign-in not confirmed; run nullify daemon login %s %s in a terminal", backend, name)
			}
			if format := resolvedOutputFormat(cmd, false); format != "table" {
				return printStructuredData(cmd, format, map[string]any{"backend": backend, "profile": name, "signedIn": true})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s profile %s is signed in.\n", backend, name)
			return nil
		},
	}
	cmd.Flags().BoolVar(&status, "status", false, "check sign-in without showing provider account details")
	return cmd
}

func subscriptionLoginCommand(ctx context.Context, backend string, home providerhome.Home, status bool) *exec.Cmd {
	binary, args := "codex", []string{"login", "--device-auth"}
	if backend == "claude-code" {
		binary, args = "claude", []string{"auth", "login", "--claudeai"}
		if status {
			args = []string{"auth", "status", "--json"}
		}
	} else if status {
		args = []string{"login", "status"}
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = home.Dir
	cmd.Env = []string{home.Key + "=" + home.Dir}
	for _, pair := range os.Environ() {
		key, _, _ := strings.Cut(pair, "=")
		switch strings.ToUpper(key) {
		case "PATH", "HOME", "USER", "LOGNAME", "TERM", "LANG", "LC_ALL", "TMPDIR", "TMP", "TEMP", "SHELL", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "APPDATA", "LOCALAPPDATA":
			cmd.Env = append(cmd.Env, pair)
		}
	}
	return cmd
}
