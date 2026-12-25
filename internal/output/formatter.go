package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/terminal"
	"github.com/spf13/cobra"
)

// Print formats and prints data based on the --output flag value. With no --output flag, a terminal gets a table
// and a pipe or file gets JSON.
func Print(cmd *cobra.Command, data []byte) error {
	return PrintTable(cmd, data, Table{})
}

// PrintTable prints data like Print, and uses t for the table format. A zero Table selects the generic table.
func PrintTable(cmd *cobra.Command, data []byte, t Table) error {
	w := cmd.OutOrStdout()
	switch Format(cmd) {
	case "yaml":
		return printYAML(w, data)
	case "table":
		return writeTable(w, data, t)
	case "sarif":
		return printSARIF(w, data)
	default:
		return printJSON(w, data)
	}
}

// Format returns the output format of cmd: the --output flag value when the user set it, "table" when stdout is a
// terminal, and "json" otherwise.
func Format(cmd *cobra.Command) string {
	format, _ := cmd.Flags().GetString("output")
	if flag := cmd.Flags().Lookup("output"); flag != nil && flag.Changed {
		return format
	}
	if isTerminal(cmd.OutOrStdout()) {
		return "table"
	}
	return "json"
}

var isTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && terminal.IsInteractive(f)
}

// Msg prints an informational message to stderr unless --quiet is set. The message is made safe to write to a
// terminal, because its arguments can hold server text.
func Msg(cmd *cobra.Command, format string, args ...any) {
	q, _ := cmd.Flags().GetBool("quiet")
	if q {
		return
	}
	fmt.Fprintln(cmd.ErrOrStderr(), chat.SafeText(fmt.Sprintf(format, args...)))
}

// isArray checks if JSON data is an array.
func isArray(data []byte) bool {
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return false
	}
	return len(raw) > 0 && raw[0] == '['
}
