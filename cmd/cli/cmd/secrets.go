package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nullify-platform/cli/internal/agenthook"
	"github.com/nullify-platform/cli/internal/chat"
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
	scanFile.Flags().StringVar(&hook, "hook", "", "Read a hook call on stdin and answer in its contract: "+agenthook.Names())
	scanFile.Long += `

With --hook it reads the hook call that a coding agent makes after it writes a file, scans the files that the agent
wrote and reports only the secrets on the lines that the agent added. The report names the file, line and rule, never
the secret value, and asks the agent to repair the file. Claude Code, Codex, Cursor and Junie get it on stderr with
exit 2; the other agents get it as JSON with exit 0.
When the scan cannot run (the call cannot be read, the tool is not a file edit, or a file is gone), it never blocks
the agent: it exits 0 and shows a warning.`
	scanFile.Example = `  nullify secrets scan-file --hook claude-code < hook-input.json`

	run := scanFile.RunE
	scanFile.RunE = func(cmd *cobra.Command, args []string) error {
		if hook == "" {
			return run(cmd, args)
		}
		if !agenthook.Agent(hook).Known() {
			return usageError("--hook takes %s", agenthook.Names())
		}
		if len(args) > 0 {
			return usageError("--hook reads the file path from the hook call, not from arguments")
		}
		return runSecretsHook(cmd.Context(), cmd, agenthook.Agent(hook))
	}
}

// hookFile is a file that a hook call wrote. edit holds the new text of the change; an edit with no new text
// stands for a whole file. update marks a file that a patch changed rather than added.
type hookFile struct {
	path   string
	edit   agenthook.Call
	update bool
}

// runSecretsHook answers a hook call that an agent makes after it writes a file. Every failure of the scan itself is a
// warning, so a broken scan never stops the agent.
func runSecretsHook(ctx context.Context, cmd *cobra.Command, agent agenthook.Agent) error {
	ctx, cancel := context.WithTimeout(ctx, hookDeadline)
	defer cancel()
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true

	call, err := readHookCall(ctx, cmd, agent)
	if err != nil {
		return secretsHookWarning(cmd, agent, err)
	}
	files, err := hookFiles(call)
	if err != nil {
		return secretsHookWarning(cmd, agent, err)
	}

	var report strings.Builder
	var unread []error
	for _, f := range files {
		content, err := f.content()
		if err != nil {
			unread = append(unread, fmt.Errorf("scan %s: %w", f.edit.ToolInput.FilePath, err))
			continue
		}
		if found := hookSecrets(f.edit, content); len(found) > 0 {
			report.WriteString(secretsHookMessage(f.edit.ToolInput.FilePath, found))
		}
	}

	if report.Len() == 0 {
		return secretsHookWarning(cmd, agent, errors.Join(unread...))
	}
	for _, e := range unread {
		fmt.Fprintf(&report, "Nullify could not scan a file for secrets: %v\n", e)
	}
	return writeHookReply(cmd, agent.AfterWrite(report.String()), errSecretWritten)
}

// content returns the text to scan: the file on disk, or the new cell of a notebook, whose file holds it in an
// escaped form.
func (f hookFile) content() ([]byte, error) {
	if f.edit.ToolName == agenthook.ToolNotebook {
		return []byte(f.edit.ToolInput.Content), nil
	}
	return os.ReadFile(f.path)
}

// secretsHookWarning shows err to the user without blocking the agent. A nil err shows nothing.
func secretsHookWarning(cmd *cobra.Command, agent agenthook.Agent, err error) error {
	text := ""
	if err != nil {
		text = "Nullify could not scan for secrets: " + strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	return writeHookReply(cmd, agent.Notice(text), nil)
}

// hookFiles returns the files that the hook call wrote.
func hookFiles(call agenthook.Call) ([]hookFile, error) {
	switch call.ToolName {
	case agenthook.ToolPatch:
		if !strings.Contains(call.ToolInput.Command, "*** Begin Patch") {
			return nil, fmt.Errorf("%w: the call holds no patch", errHookInput)
		}
		var files []hookFile
		for _, f := range patchedFiles(call.ToolInput.Command) {
			f.path = hookPath(call.Cwd, f.edit.ToolInput.FilePath)
			files = append(files, f)
		}
		return files, nil
	case agenthook.ToolWrite, agenthook.ToolEdit, agenthook.ToolMultiEdit, agenthook.ToolNotebook:
		if call.ToolInput.FilePath == "" {
			return nil, fmt.Errorf("%w: the call names no file", errHookInput)
		}
		return []hookFile{{path: hookPath(call.Cwd, call.ToolInput.FilePath), edit: call}}, nil
	}
	return nil, fmt.Errorf("%w: the tool %q does not write a file", errHookInput, call.ToolName)
}

// hookPath returns path, resolved against dir when it is relative.
func hookPath(dir, path string) string {
	if filepath.IsAbs(path) || dir == "" {
		return path
	}
	return filepath.Join(dir, path)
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
			files[current].edit.ToolInput.Edits = append(files[current].edit.ToolInput.Edits, agenthook.Edit{NewString: strings.Join(hunk, "\n")})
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

// hookSecrets returns the secrets in content that the tool call in wrote. For an edit these are the secrets on the
// lines of the new text. When the new text cannot be found in the file, every secret in the file counts.
func hookSecrets(in agenthook.Call, content []byte) []scanfile.NormalizedFinding {
	all := scanfile.ScanContent(content, in.ToolInput.FilePath, "")

	var added []string
	switch {
	case in.ToolInput.Append:
		added = []string{in.ToolInput.Content}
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

// hookFileName returns a file name for the text that an agent reads. A repository can hold a name with line breaks or
// control characters, which would read as instructions, so such a name is quoted.
func hookFileName(name string) string {
	if chat.SafeLine(name) == name {
		return name
	}
	return strconv.QuoteToASCII(name)
}

// secretsHookMessage tells the model where each secret is and what to do. It never contains a secret value.
func secretsHookMessage(file string, found []scanfile.NormalizedFinding) string {
	file = hookFileName(file)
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
