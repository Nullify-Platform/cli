// Package sessions manages native coding agent terminals on a selected host.
package sessions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/providerhome"
)

var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	serverPattern = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._-]*@)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	pathPattern   = regexp.MustCompile(`^[a-zA-Z0-9_./][-a-zA-Z0-9_./+ ]*$`)
)

// ValidServer accepts local or a single OpenSSH destination.
func ValidServer(server string) bool { return len(server) <= 255 && serverPattern.MatchString(server) }

// Request identifies one operation. Directory is a path on the execution host.
type Request struct {
	Action, Name, Agent, Directory string
}

// Client connects the terminal to a local process or to OpenSSH.
type Client struct {
	Server   string
	In       io.Reader
	Out, Err io.Writer
	run      func(context.Context, string, ...string) error
}

func (c Client) command(ctx context.Context, program string, args ...string) error {
	if c.run != nil {
		return c.run(ctx, program, args...)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.In, c.Out, c.Err
	if program == "tmux" {
		cmd.Env = []string{}
		for _, key := range []string{"HOME", "PATH", "USER", "LOGNAME", "SHELL", "TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "XDG_RUNTIME_DIR", "TMUX_TMPDIR"} {
			if value, ok := os.LookupEnv(key); ok {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}
	}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("run %s: %w", program, err)
	}
	return nil
}

// Do executes a single operation. Only attachment can be retried after a disconnect.
func (c Client) Do(ctx context.Context, r Request) error {
	if !ValidServer(c.Server) {
		return errors.New("use local or an SSH destination such as user@build-server")
	}
	if r.Action != "list" && !namePattern.MatchString(r.Name) {
		return errors.New("use a session name of 1 to 64 letters, digits, underscores or hyphens starting with a letter or digit")
	}
	switch r.Action {
	case "new":
		if r.Agent != "claude-code" && r.Agent != "codex" {
			return errors.New("choose --agent claude-code or --agent codex")
		}
		if !pathPattern.MatchString(r.Directory) {
			return errors.New("use a directory path with letters, digits, spaces, dots, slashes, underscores, hyphens or plus signs")
		}
	case "list", "attach", "stop":
	default:
		return errors.New("unknown session action")
	}
	if c.Server == "local" {
		return c.local(ctx, r)
	}
	return c.remote(ctx, r)
}

func (c Client) local(ctx context.Context, r Request) error {
	args := []string{"-L", "nullify-cli", "-f", "/dev/null"}
	target := "=" + r.Name
	switch r.Action {
	case "new":
		bin := r.Agent
		if bin == "claude-code" {
			bin = "claude"
		}
		if _, err := exec.LookPath(bin); err != nil {
			return fmt.Errorf("install and sign in to %s on this machine: %w", bin, err)
		}
		info, err := os.Stat(r.Directory)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("cannot open directory %q on this machine", r.Directory)
		}
		args = append(args, "new-session", "-d", "-s", r.Name, "-c", r.Directory, "-n", r.Agent)
		profile, err := providerhome.Resolve(r.Agent)
		if err != nil {
			return err
		}
		if profile.Dir != "" {
			args = append(args, "-e", profile.Key+"="+profile.Dir)
		}
		for _, key := range []string{"PATH", "HOME"} {
			if value, ok := os.LookupEnv(key); ok {
				args = append(args, "-e", key+"="+value)
			}
		}
		args = append(args, "env", bin)
	case "list":
		args = append(args, "list-sessions", "-F", "#{session_name}  #{pane_current_command}  clients=#{session_attached}")
		var diagnostic bytes.Buffer
		stderr := c.Err
		c.Err = &diagnostic
		err := c.command(ctx, "tmux", args...)
		msg := strings.TrimSpace(diagnostic.String())
		if err != nil && (strings.HasPrefix(msg, "no server running on ") ||
			strings.HasPrefix(msg, "error connecting to ") && strings.HasSuffix(msg, "(No such file or directory)")) {
			if c.Out != nil {
				fmt.Fprintln(c.Out, "No running sessions.")
			}
			return nil
		}
		if stderr != nil {
			fmt.Fprint(stderr, diagnostic.String())
		}
		return err
	case "attach":
		args = append(args, "attach-session", "-t", target)
	case "stop":
		args = append(args, "kill-session", "-t", target)
	}
	return c.command(ctx, "tmux", args...)
}

func (c Client) remote(ctx context.Context, r Request) error {
	line := []string{"exec", "nullify", "session", r.Action}
	if r.Action != "list" {
		line = append(line, r.Name)
	}
	switch r.Action {
	case "new":
		dir := r.Directory
		if strings.Contains(dir, " ") {
			dir = "'" + dir + "'"
		}
		line = append(line, "--agent", r.Agent, "--dir", dir, "--detach")
	case "stop":
		line = append(line, "--yes")
	}
	args := []string{"-T"}
	if r.Action == "attach" {
		args = []string{"-t", "-o", "ControlMaster=no", "-o", "ControlPath=none"}
	}
	args = append(args, "-o", "BatchMode=yes", "-o", "ForwardAgent=no",
		"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=10",
		"--", c.Server, strings.Join(line, " "))
	for delay := time.Second; ; delay = min(delay*2, 20*time.Second) {
		err := c.command(ctx, "ssh", args...)
		var exit *exec.ExitError
		if r.Action != "attach" || !errors.As(err, &exit) || exit.ExitCode() != 255 {
			return err
		}
		fmt.Fprintf(c.Err, "SSH disconnected. Retrying attachment to %s on %s in %s. Press Ctrl+C to stop.\n", r.Name, c.Server, delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}
