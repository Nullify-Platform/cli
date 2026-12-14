package wizard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// mcpEnv is what the MCP step reads from the machine and asks the person.
type mcpEnv struct {
	projectRoot string
	// home is the home directory, empty when it is unknown.
	home     string
	lookPath func(file string) (string, error)
	// confirm asks the person a yes or no question and reports a yes. With no terminal it reports no.
	confirm func(question string) bool
	// mcpURL is the hosted Nullify MCP server when it answered the probe. Empty uses the local server.
	mcpURL string
	// mcpNote says why the local server is used, or is empty.
	mcpNote string
}

// systemMCPEnv is the working directory, the home directory, and the PATH of
// this process, and the MCP server that hosted picks.
func systemMCPEnv(ctx context.Context, hosted HostedMCP, input io.Reader) (mcpEnv, error) {
	projectRoot, err := os.Getwd()
	if err != nil {
		return mcpEnv{}, fmt.Errorf("failed to get working directory: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	mcpURL, mcpNote := hosted(ctx)
	return mcpEnv{
		projectRoot: projectRoot,
		home:        home,
		lookPath:    exec.LookPath,
		confirm:     func(question string) bool { return confirmOnTerminal(input, question) },
		mcpURL:      mcpURL,
		mcpNote:     mcpNote,
	}, nil
}

// HostedMCP returns the URL of the hosted Nullify MCP server when it answers the same probe that 'nullify
// integrate' uses. Else it returns no URL and says why the local server, 'nullify mcp serve', is used.
type HostedMCP func(ctx context.Context) (mcpURL, note string)

// confirmOnTerminal asks question on stdout and reads the answer from stdin. Only "y" or "yes" is a yes. With no
// terminal on stdin, it asks nothing and reports no.
func confirmOnTerminal(input io.Reader, question string) bool {
	if input == nil {
		return false
	}
	fmt.Printf("  %s [y/N]: ", question)
	answer, err := bufio.NewReader(input).ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

// mcpServeArgs is the command that every client runs to start the server.
var mcpServeArgs = []string{"mcp", "serve"}

// claudeUserScopeCommand is the command that adds the server to Claude Code's user scope, which is ~/.claude.json.
// The CLI only shows it: the person runs it to use Nullify in every project.
func (env mcpEnv) claudeUserScopeCommand() string {
	if env.mcpURL != "" {
		return "claude mcp add --transport http --scope user " + mcpServerName + " " + env.mcpURL
	}
	return "claude " + strings.Join(append([]string{"mcp", "add", "--scope", "user", mcpServerName, "--", "nullify"}, mcpServeArgs...), " ")
}

// cursorFormat is .cursor/mcp.json.
func (env mcpEnv) cursorFormat() mcpConfigFormat {
	if env.mcpURL != "" {
		return mcpConfigFormat{key: "mcpServers", entry: map[string]any{"url": env.mcpURL}}
	}
	return mcpConfigFormat{key: "mcpServers", entry: map[string]any{"command": "nullify", "args": mcpServeArgs}}
}

// claudeProjectFormat is .mcp.json in the project root.
func (env mcpEnv) claudeProjectFormat() mcpConfigFormat {
	if env.mcpURL != "" {
		return mcpConfigFormat{key: "mcpServers", entry: map[string]any{"type": "http", "url": env.mcpURL}}
	}
	return mcpConfigFormat{key: "mcpServers", entry: map[string]any{"command": "nullify", "args": mcpServeArgs}}
}

// vscodeFormat is .vscode/mcp.json, whose servers are under "servers".
func (env mcpEnv) vscodeFormat() mcpConfigFormat {
	if env.mcpURL != "" {
		return mcpConfigFormat{key: "servers", entry: map[string]any{"type": "http", "url": env.mcpURL}}
	}
	return mcpConfigFormat{key: "servers", entry: map[string]any{"type": "stdio", "command": "nullify", "args": mcpServeArgs}}
}

// configureMCPClients offers to configure each AI tool that it detects, and says so only for a config that the tool
// reads. It writes only project files, and each one only after the person says yes. With no terminal, it writes
// nothing and shows the entries to add.
func configureMCPClients(out io.Writer, env mcpEnv) {
	detected, configured := false, false
	if env.mcpURL != "" {
		fmt.Fprintf(out, "  The Nullify MCP server is the hosted server at %s. Each tool asks you to sign in to Nullify the first time it connects.\n", env.mcpURL)
	} else {
		fmt.Fprintf(out, "  Warning: %s\n", env.mcpNote)
	}

	if dirExists(filepath.Join(env.projectRoot, ".cursor")) {
		detected = true
		configured = offerFile(out, env, "Cursor", filepath.Join(env.projectRoot, ".cursor", "mcp.json"), env.cursorFormat()) || configured
	}
	if hasClaudeCode(env) {
		detected = true
		configured = offerFile(out, env, "Claude Code", filepath.Join(env.projectRoot, ".mcp.json"), env.claudeProjectFormat()) || configured
		fmt.Fprintf(out, "  To use Nullify in every Claude Code project, run: %s\n", env.claudeUserScopeCommand())
	}
	if dirExists(filepath.Join(env.projectRoot, ".vscode")) {
		detected = true
		configured = offerFile(out, env, "VS Code", filepath.Join(env.projectRoot, ".vscode", "mcp.json"), env.vscodeFormat()) || configured
	}

	switch {
	case !detected:
		fmt.Fprintln(out, "  No AI tools detected. You can manually configure MCP by running 'nullify mcp serve'.")
	case !configured:
		fmt.Fprintln(out, "  No MCP config was changed.")
	}
}

// offerFile asks before it adds the nullify entry to one client's project config file. With a no, it shows the
// entry to add by hand.
func offerFile(out io.Writer, env mcpEnv, client, path string, format mcpConfigFormat) bool {
	if !env.confirm(fmt.Sprintf("Add the Nullify MCP server for %s to %s?", client, path)) {
		fmt.Fprintf(out, "  Did not change %s. To use Nullify in %s, add this entry to it:\n%s\n", path, client, indent(format.snippet(), "    "))
		return false
	}
	return configureByFile(out, client, path, format)
}

// hasClaudeCode reports whether Claude Code is installed: its CLI is on the
// PATH, or its user config exists.
func hasClaudeCode(env mcpEnv) bool {
	if _, err := env.lookPath("claude"); err == nil {
		return true
	}
	if env.home == "" {
		return false
	}
	return dirExists(filepath.Join(env.home, ".claude")) || fileExists(filepath.Join(env.home, ".claude.json"))
}

// configureByFile adds the nullify entry to one client's config file, tells
// the person what happened, and reports whether the client is configured. A
// file that cannot be changed safely is left alone, and the person is shown the
// entry to add by hand.
func configureByFile(out io.Writer, client, path string, format mcpConfigFormat) bool {
	added, err := writeMCPConfig(path, format)
	switch {
	case errors.Is(err, ErrUnreadableMCPConfig):
		fmt.Fprintf(out, "  Did not configure %s: %s is not plain JSON (it may hold comments or a trailing comma), so it was left unchanged. Add this entry to it by hand:\n%s\n",
			client, path, indent(format.snippet(), "    "))
		return false
	case err != nil:
		fmt.Fprintf(out, "  Did not configure %s: %v. Add this entry to %s by hand:\n%s\n",
			client, err, path, indent(format.snippet(), "    "))
		return false
	case !added:
		fmt.Fprintf(out, "  %s already has a nullify MCP server (%s)\n", client, path)
		return true
	default:
		fmt.Fprintf(out, "  Configured MCP for %s (%s)\n", client, path)
		return true
	}
}

// indent prefixes every line of text with prefix.
func indent(text, prefix string) string {
	return prefix + strings.ReplaceAll(text, "\n", "\n"+prefix)
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
