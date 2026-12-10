package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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

// Hook contracts of 'nullify secrets scan-file --hook'.
const (
	scanHookCodex  = "codex"
	scanHookCursor = "cursor"
)

// scanFileHooks are the values of 'nullify secrets scan-file --hook'.
var scanFileHooks = []string{hookClaudeCode, scanHookCodex, scanHookCursor}

// errHookInput is the error of a hook call that the scan cannot read.
var errHookInput = errors.New("the hook call cannot be read")

// addScanFileHook adds --hook to 'nullify secrets scan-file'. root.go registers the command in its init, which runs
// before this one.
func addScanFileHook() {
	scanFile, _, err := secretsCmd.Find([]string{"scan-file"})
	if err != nil || scanFile == secretsCmd {
		panic("secrets scan-file is not registered before secrets.go init")
	}

	var hook string
	scanFile.Flags().StringVar(&hook, "hook", "", "Read a hook call on stdin and answer in its contract: "+strings.Join(scanFileHooks, ", "))
	scanFile.Long += `

With --hook it reads the hook call of a coding agent on stdin, scans the files that the agent wrote and reports only
the secrets on the lines that the agent added. On a secret it exits 2 and names the file, line and rule on stderr,
never the secret value.
  claude-code  a Claude Code PostToolUse call for Edit, MultiEdit or Write
  codex        a Codex PostToolUse call for apply_patch: the files that the patch adds or changes
  cursor       a Cursor afterFileEdit call. Cursor cannot undo the edit, so the report asks the agent to fix it.
When the scan cannot run (the call cannot be read, the tool is not a file edit, or a file is gone), it never blocks
the agent: it exits 0 and shows a warning.`
	scanFile.Example = `  nullify secrets scan-file --hook claude-code < hook-input.json`

	run := scanFile.RunE
	scanFile.RunE = func(cmd *cobra.Command, args []string) error {
		if hook == "" {
			return run(cmd, args)
		}
		if !slices.Contains(scanFileHooks, hook) {
			return usageError("--hook takes %s", strings.Join(scanFileHooks, ", "))
		}
		if len(args) > 0 {
			return usageError("--hook reads the file path from the hook call, not from arguments")
		}
		return runSecretsHook(cmd, hook)
	}
}

// hookFile is a file that a hook call wrote. edit holds the new text of the change; an edit with no new text
// stands for a whole file. update marks a file that a patch changed rather than added.
type hookFile struct {
	path   string
	edit   claudeHookInput
	update bool
}

// runSecretsHook answers a PostToolUse or afterFileEdit hook call. A secret blocks with exit 2. Every failure of the
// scan itself exits 0 with a warning, so a broken scan never stops the agent.
func runSecretsHook(cmd *cobra.Command, hook string) error {
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true

	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInputBytes))
	if err != nil {
		return secretsHookWarning(cmd, hook, fmt.Errorf("%w: %w", errHookInput, err))
	}
	files, err := hookFiles(hook, data)
	if err != nil {
		return secretsHookWarning(cmd, hook, err)
	}

	var report strings.Builder
	var unread []error
	for _, f := range files {
		content, err := os.ReadFile(f.path)
		if err != nil {
			unread = append(unread, fmt.Errorf("scan %s: %w", f.edit.ToolInput.FilePath, err))
			continue
		}
		if found := hookSecrets(f.edit, content); len(found) > 0 {
			report.WriteString(secretsHookMessage(f.edit.ToolInput.FilePath, found))
		}
	}

	if report.Len() == 0 {
		return secretsHookWarning(cmd, hook, errors.Join(unread...))
	}
	for _, e := range unread {
		fmt.Fprintf(&report, "Nullify could not scan a file for secrets: %v\n", e)
	}
	fmt.Fprint(cmd.ErrOrStderr(), report.String())
	return withExitCode(hookBlockExit, errSecretWritten)
}

// secretsHookWarning shows err to the user without blocking the agent: as a systemMessage for Claude Code and
// Codex, which show it as a warning, and on stderr for Cursor, whose afterFileEdit hook has no output fields. A nil
// err shows nothing.
func secretsHookWarning(cmd *cobra.Command, hook string, err error) error {
	if err == nil {
		return nil
	}
	text := "Nullify could not scan for secrets: " + strings.ReplaceAll(err.Error(), "\n", "; ")
	if hook == scanHookCursor {
		fmt.Fprintln(cmd.ErrOrStderr(), text)
		return nil
	}
	return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"systemMessage": text})
}

// hookFiles returns the files that the hook call in data wrote.
func hookFiles(hook string, data []byte) ([]hookFile, error) {
	switch hook {
	case scanHookCodex:
		return codexHookFiles(data)
	case scanHookCursor:
		return cursorHookFiles(data)
	}

	var in claudeHookInput
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("%w: %w", errHookInput, err)
	}
	if !slices.Contains([]string{"Edit", "MultiEdit", "Write"}, in.ToolName) {
		return nil, fmt.Errorf("%w: the tool %q is not Edit, MultiEdit or Write", errHookInput, in.ToolName)
	}
	if in.ToolInput.FilePath == "" {
		return nil, fmt.Errorf("%w: the call has no file_path", errHookInput)
	}
	return []hookFile{{path: hookPath(in.Cwd, in.ToolInput.FilePath), edit: in}}, nil
}

// hookPath returns path, resolved against dir when it is relative.
func hookPath(dir, path string) string {
	if filepath.IsAbs(path) || dir == "" {
		return path
	}
	return filepath.Join(dir, path)
}

// codexHookFiles reads a Codex PostToolUse call for apply_patch. The patch is in tool_input.command.
func codexHookFiles(data []byte) ([]hookFile, error) {
	var in struct {
		Cwd       string `json:"cwd"`
		ToolName  string `json:"tool_name"`
		ToolInput struct {
			Command string `json:"command"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("%w: %w", errHookInput, err)
	}
	if in.ToolName != "apply_patch" {
		return nil, fmt.Errorf("%w: the tool %q is not apply_patch", errHookInput, in.ToolName)
	}
	if !strings.Contains(in.ToolInput.Command, "*** Begin Patch") {
		return nil, fmt.Errorf("%w: tool_input.command holds no patch", errHookInput)
	}

	var files []hookFile
	for _, f := range patchedFiles(in.ToolInput.Command) {
		f.path = hookPath(in.Cwd, f.edit.ToolInput.FilePath)
		files = append(files, f)
	}
	return files, nil
}

// patchedFiles returns the files that an apply_patch patch adds or changes, with the added lines of each change as
// its edits. A file that the patch adds is scanned whole. A file that it deletes, or a change that adds no line,
// is not scanned.
func patchedFiles(patch string) []hookFile {
	var files []hookFile
	current, update := -1, false
	var hunk []string
	flush := func() {
		if current >= 0 && len(hunk) > 0 {
			files[current].edit.ToolInput.Edits = append(files[current].edit.ToolInput.Edits, hookEdit{NewString: strings.Join(hunk, "\n")})
		}
		hunk = nil
	}

	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "*** Move to: ") && current >= 0:
			flush()
			files[current].edit.ToolInput.FilePath = strings.TrimSpace(strings.TrimPrefix(line, "*** Move to: "))
		case strings.HasPrefix(line, "*** Add File: "), strings.HasPrefix(line, "*** Update File: "):
			flush()
			update = strings.HasPrefix(line, "*** Update File: ")
			var f hookFile
			f.edit.ToolInput.FilePath = strings.TrimSpace(line[strings.Index(line, ": ")+2:])
			f.update = update
			files = append(files, f)
			current = len(files) - 1
		case strings.HasPrefix(line, "*** ") && line != "*** End of File":
			flush()
			current = -1
		case current >= 0 && update && strings.HasPrefix(line, "+"):
			hunk = append(hunk, line[1:])
		default:
			flush()
		}
	}
	flush()

	var scanned []hookFile
	for _, f := range files {
		if f.update && len(f.edit.ToolInput.Edits) == 0 {
			continue
		}
		scanned = append(scanned, f)
	}
	return scanned
}

// cursorHookFiles reads a Cursor afterFileEdit call: file_path and the edits with their new text.
func cursorHookFiles(data []byte) ([]hookFile, error) {
	var in struct {
		FilePath       string     `json:"file_path"`
		Edits          []hookEdit `json:"edits"`
		WorkspaceRoots []string   `json:"workspace_roots"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("%w: %w", errHookInput, err)
	}
	if in.FilePath == "" {
		return nil, fmt.Errorf("%w: the call has no file_path", errHookInput)
	}

	root := ""
	if len(in.WorkspaceRoots) > 0 {
		root = in.WorkspaceRoots[0]
	}
	var edit claudeHookInput
	edit.ToolInput.FilePath = in.FilePath
	edit.ToolInput.Edits = in.Edits
	return []hookFile{{path: hookPath(root, in.FilePath), edit: edit}}, nil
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
