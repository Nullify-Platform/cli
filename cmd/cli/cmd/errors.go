package cmd

import (
	"fmt"

	"github.com/nullify-platform/cli/internal/chat"
	"github.com/spf13/cobra"
)

// terminalError is a command error with a message that is safe to write to a terminal. Error bodies and other
// server text in the message can hold escape sequences and control characters, which the message removes.
type terminalError struct {
	err error
}

func (e *terminalError) Error() string {
	return chat.SafeText(e.err.Error())
}

func (e *terminalError) Unwrap() error {
	return e.err
}

func reportError(
	cmd *cobra.Command,
	err error,
	format string,
	args ...any,
) error {
	fmt.Fprint(cmd.ErrOrStderr(), chat.SafeText(fmt.Sprintf(format, args...)))
	cmd.SilenceErrors = true
	return err
}
