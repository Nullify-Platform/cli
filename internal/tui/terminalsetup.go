package tui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui/transcript"
)

// errNotPlainJSON is the error of a keybindings file that has comments or other text that plain JSON does not allow.
var errNotPlainJSON = errors.New("the file is not plain JSON, for example it has comments")

// shiftEnterBinding makes shift+enter send escape and return in the terminal of a VS Code based editor. The chat reads
// that as alt+enter, which inserts a new line.
var shiftEnterBinding = map[string]any{
	"key":     "shift+enter",
	"command": "workbench.action.terminal.sendSequence",
	"args":    map[string]string{"text": "\x1b\r"},
	"when":    "terminalFocus",
}

// vscodeEditor returns the name of the VS Code based editor that runs the terminal and the folder of its settings
// under the user config folder, or "" when the terminal is not in such an editor.
func vscodeEditor() (name, folder string) {
	if os.Getenv("TERM_PROGRAM") != "vscode" {
		return "", ""
	}
	hints := strings.ToLower(os.Getenv("VSCODE_GIT_ASKPASS_MAIN") + " " + os.Getenv("VSCODE_IPC_HOOK_CLI") + " " + os.Getenv("__CFBundleIdentifier"))
	switch {
	case os.Getenv("CURSOR_TRACE_ID") != "" || strings.Contains(hints, "cursor"):
		return "Cursor", "Cursor"
	case strings.Contains(hints, "windsurf"):
		return "Windsurf", "Windsurf"
	default:
		return "VS Code", "Code"
	}
}

// runTerminalSetup shows how to make shift+enter insert a new line in this terminal. In a VS Code based editor it
// offers to add the key binding, and writes it only after the user says yes.
func runTerminalSetup(m model, _ string) (model, tea.Cmd) {
	name, folder := vscodeEditor()
	if name == "" {
		return m, m.println(terminalInstructions(os.Getenv("TERM_PROGRAM")))
	}

	binding, err := json.MarshalIndent(shiftEnterBinding, "", "  ")
	if err != nil {
		return m, m.notice(transcript.NoticeError, "The key binding could not be built: "+err.Error())
	}
	config, err := os.UserConfigDir()
	if err != nil {
		return m, m.println("Add this key binding to the keybindings.json of " + name + ":\n" + string(binding))
	}
	path := filepath.Join(config, folder, "User", "keybindings.json")

	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		data = nil
	case err != nil:
		return m, m.println("The key bindings of " + name + " could not be read (" + chat.SafeLine(err.Error()) + "). Add this key binding to " + homeRelative(path) + ":\n" + string(binding))
	}
	if hasShiftEnter(data) {
		return m, m.println("Shift+enter already inserts a new line in the terminal of " + name + ": " + homeRelative(path) + " has the key binding.")
	}
	updated, err := addBinding(data)
	if err != nil {
		return m, m.println("Nullify does not change " + homeRelative(path) + ", because " + err.Error() + ". Add this key binding to it yourself:\n" + string(binding))
	}

	lines := append([]string{"Nullify adds this key binding to " + homeRelative(path) + ", so shift+enter inserts a new line in the terminal of " + name + ":", ""},
		strings.Split(string(binding), "\n")...)
	write := m.rt.track(func() tea.Msg {
		err := writeKeybindings(path, updated)
		return textDoneMsg{label: "The key binding was not added", text: "Added the key binding to " + homeRelative(path) + ". Shift+enter now inserts a new line in the terminal of " + name + ".", err: err}
	})
	return m.openInfo(newConfirm("Make shift+enter insert a new line?", lines, "Yes, add the key binding", "No", write)), nil
}

// hasShiftEnter reports whether a keybindings file already sends a sequence on shift+enter in the terminal.
func hasShiftEnter(data []byte) bool {
	text := string(data)
	return strings.Contains(text, `"shift+enter"`) && strings.Contains(text, "workbench.action.terminal.sendSequence")
}

// addBinding returns the keybindings file data with shiftEnterBinding added. Empty data gives a new file.
func addBinding(data []byte) ([]byte, error) {
	var bindings []json.RawMessage
	if strings.TrimSpace(string(data)) != "" {
		if err := json.Unmarshal(data, &bindings); err != nil {
			return nil, errNotPlainJSON
		}
	}
	binding, err := json.Marshal(shiftEnterBinding)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(append(bindings, binding), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// writeKeybindings writes the keybindings file and keeps its mode.
func writeKeybindings(path string, data []byte) error {
	mode := fs.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	return writeFileAtomic(path, data, mode)
}

// terminalInstructions says how to get a new line in a terminal that the chat cannot set up itself.
func terminalInstructions(program string) string {
	keys := "In every terminal, ctrl+j or \\ then enter inserts a new line."
	switch program {
	case "iTerm.app":
		return "In iTerm2, open Settings > Profiles > Keys > Key Mappings, press +, press shift+enter as the shortcut, " +
			"choose \"Send Hex Codes\" and type 0x1b 0x0d. " + keys
	case "Apple_Terminal":
		return "In Terminal, open Settings > Profiles > Keyboard and turn on \"Use Option as Meta key\". Then option+enter " +
			"inserts a new line. Terminal cannot map shift+enter. " + keys
	case "WezTerm", "ghostty", "kitty":
		return fmt.Sprintf("%s reports shift+enter to the chat, so it already inserts a new line. %s", program, keys)
	default:
		name := chat.SafeLine(program)
		if name == "" {
			name = "this terminal"
		}
		return "Nullify cannot set up " + name + ". Map shift+enter to send escape and return (0x1b 0x0d) in its key " +
			"settings, or use option+enter or alt+enter. " + keys
	}
}
