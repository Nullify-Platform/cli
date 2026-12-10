package wizard

import (
	"bufio"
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
}

// systemMCPEnv is the working directory, the home directory, and the PATH of
// this process.
func systemMCPEnv() (mcpEnv, error) {
	projectRoot, err := os.Getwd()
	if err != nil {
		return mcpEnv{}, fmt.Errorf("failed to get working directory: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return mcpEnv{
		projectRoot: projectRoot,
		home:        home,
		lookPath:    exec.LookPath,
		confirm:     confirmOnTerminal,
	}, nil
}

// confirmOnTerminal asks question on stdout and reads the answer from stdin. Only "y" or "yes" is a yes. With no
// terminal on stdin, it asks nothing and reports no.
func confirmOnTerminal(question string) bool {
	if !stdinIsTTY() {
		return false
	}
	fmt.Printf("  %s [y/N]: ", question)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

// mcpServeArgs is the command that every client runs to start the server.
var mcpServeArgs = []string{"mcp", "serve"}

// claudeUserScopeCommand adds the server to Claude Code's user scope, which is ~/.claude.json. The CLI only shows it:
// the person runs it to use Nullify in every project.
var claudeUserScopeCommand = "claude " + strings.Join(append([]string{"mcp", "add", "--scope", "user", mcpServerName, "--", "nullify"}, mcpServeArgs...), " ")

var (
	// cursorFormat is .cursor/mcp.json.
	cursorFormat = mcpConfigFormat{
		key:   "mcpServers",
		entry: map[string]any{"command": "nullify", "args": mcpServeArgs},
	}
	// claudeProjectFormat is .mcp.json in the project root.
	claudeProjectFormat = mcpConfigFormat{
		key:   "mcpServers",
		entry: map[string]any{"command": "nullify", "args": mcpServeArgs},
	}
	// vscodeFormat is .vscode/mcp.json, whose servers are under "servers".
	vscodeFormat = mcpConfigFormat{
		key:   "servers",
		entry: map[string]any{"type": "stdio", "command": "nullify", "args": mcpServeArgs},
	}
)

// configureMCPClients offers to configure each AI tool that it detects, and says so only for a config that the tool
// reads. It writes only project files, and each one only after the person says yes. With no terminal, it writes
// nothing and shows the entries to add.
func configureMCPClients(out io.Writer, env mcpEnv) {
	detected, configured := false, false

	if dirExists(filepath.Join(env.projectRoot, ".cursor")) {
		detected = true
		configured = offerFile(out, env, "Cursor", filepath.Join(env.projectRoot, ".cursor", "mcp.json"), cursorFormat) || configured
	}
	if hasClaudeCode(env) {
		detected = true
		configured = offerFile(out, env, "Claude Code", filepath.Join(env.projectRoot, ".mcp.json"), claudeProjectFormat) || configured
		fmt.Fprintf(out, "  To use Nullify in every Claude Code project, run: %s\n", claudeUserScopeCommand)
	}
	if dirExists(filepath.Join(env.projectRoot, ".vscode")) {
		detected = true
		configured = offerFile(out, env, "VS Code", filepath.Join(env.projectRoot, ".vscode", "mcp.json"), vscodeFormat) || configured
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
