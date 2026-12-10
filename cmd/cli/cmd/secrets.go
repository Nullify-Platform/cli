package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullify-platform/cli/internal/scanfile"
	"github.com/spf13/cobra"
)

var secretsCmd = &cobra.Command{
	Use:   "secrets",
	Short: "Local secrets scanning",
	Long:  "Local, in-process secret scanning. Scans run entirely on this machine; no file content is sent to the Nullify API.",
}

// errSecretWritten is the error of a hook call that found a secret in the file that a tool wrote.
var errSecretWritten = errors.New("a secret was written to a file")

func init() {
	rootCmd.AddCommand(secretsCmd)
	addScanFileHook()
}

// addScanFileHook adds --hook to 'nullify secrets scan-file'. root.go registers the command in its init, which runs
// before this one.
func addScanFileHook() {
	scanFile, _, err := secretsCmd.Find([]string{"scan-file"})
	if err != nil || scanFile == secretsCmd {
		panic("secrets scan-file is not registered before secrets.go init")
	}

	var hook string
	scanFile.Flags().StringVar(&hook, "hook", "", "Read a hook call on stdin and answer in its contract: claude-code")
	scanFile.Long += `

With --hook claude-code it reads a Claude Code PostToolUse hook call for Edit or Write on stdin and scans the file
that the tool wrote. For an Edit it reports only the secrets in the new text. On a secret it exits 2 and names the
file, line and rule on stderr, never the secret value, so Claude Code shows the message to the model.`
	scanFile.Example = `  nullify secrets scan-file --hook claude-code < hook-input.json`

	run := scanFile.RunE
	scanFile.RunE = func(cmd *cobra.Command, args []string) error {
		if hook == "" {
			return run(cmd, args)
		}
		if hook != hookClaudeCode {
			return usageError("--hook takes %s", hookClaudeCode)
		}
		if len(args) > 0 {
			return usageError("--hook reads the file path from the hook call, not from arguments")
		}
		return runSecretsHook(cmd)
	}
}

// runSecretsHook answers a Claude Code PostToolUse hook call for Edit, MultiEdit or Write.
func runSecretsHook(cmd *cobra.Command) error {
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInputBytes))
	if err != nil {
		return usageError("read the hook call: %w", err)
	}
	var in claudeHookInput
	if err := json.Unmarshal(data, &in); err != nil {
		return usageError("read the hook call: %w", err)
	}
	if in.ToolInput.FilePath == "" {
		return nil
	}

	path := in.ToolInput.FilePath
	if !filepath.IsAbs(path) && in.Cwd != "" {
		path = filepath.Join(in.Cwd, path)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Nullify could not scan %s for secrets: %v\n", in.ToolInput.FilePath, err)
		return withExitCode(1, fmt.Errorf("scan %s: %w", in.ToolInput.FilePath, err))
	}

	found := hookSecrets(in, content)
	if len(found) == 0 {
		return nil
	}
	fmt.Fprint(cmd.ErrOrStderr(), secretsHookMessage(in.ToolInput.FilePath, found))
	return withExitCode(hookBlockExit, errSecretWritten)
}

// hookSecrets returns the secrets in content that the tool call in wrote. For an edit these are the secrets on the
// lines of the new text. When the new text cannot be found in the file, every secret in the file counts.
func hookSecrets(in claudeHookInput, content []byte) []scanfile.NormalizedFinding {
	all := scanfile.ScanContent(content, in.ToolInput.FilePath, "")

	var added []string
	switch {
	case in.ToolInput.NewString != "":
		added = []string{in.ToolInput.NewString}
	case len(in.ToolInput.Edits) > 0:
		for _, e := range in.ToolInput.Edits {
			added = append(added, e.NewString)
		}
	default:
		return all
	}

	text := string(content)
	var lines [][2]int
	for _, s := range added {
		if s == "" {
			continue
		}
		at := strings.Index(text, s)
		if at < 0 {
			return all
		}
		first := strings.Count(text[:at], "\n") + 1
		lines = append(lines, [2]int{first, first + strings.Count(s, "\n")})
	}

	var found []scanfile.NormalizedFinding
	for _, f := range all {
		for _, r := range lines {
			if f.StartLine <= r[1] && f.EndLine >= r[0] {
				found = append(found, f)
				break
			}
		}
	}
	return found
}

// secretsHookMessage tells the model where each secret is and what to do. It never contains a secret value.
func secretsHookMessage(file string, found []scanfile.NormalizedFinding) string {
	noun := "secrets"
	if len(found) == 1 {
		noun = "secret"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Nullify found %d %s in the change to %s:\n", len(found), noun, file)
	for _, f := range found {
		fmt.Fprintf(&b, "  %s:%d: %s\n", file, f.StartLine, scanfile.RuleName(f))
	}
	b.WriteString("Remove each secret from the file and read it from an environment variable or a secret store instead. " +
		"If the value is real and was ever shared, tell the user to rotate it.\n")
	return b.String()
}
