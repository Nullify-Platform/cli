package cmd

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/spf13/cobra"
)

const serverInfoTimeout = 5 * time.Second

// terminalError is a command error with a message that is safe to write to a terminal. Error bodies and other
// server text in the message can hold escape sequences and control characters, which the message removes.
type terminalError struct {
	err error
	// hint is the next step, or empty.
	hint string
}

func (e *terminalError) Error() string {
	text := e.err.Error()
	if e.hint != "" {
		text += ". " + e.hint
	}
	return chat.SafeText(text)
}

func (e *terminalError) Unwrap() error {
	return e.err
}

// olderServerHint names the CLI release to install when a self-hosted installation lacks a route that this CLI calls,
// because the installation ships an older CLI. It is empty for every other error.
func olderServerHint(ctx context.Context, err error) string {
	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) || !apiErr.IsRouteMissing() {
		return ""
	}
	selectedHost, err := updateHost(ctx)
	if err != nil || !instance.IsSelfHosted(selectedHost) {
		return ""
	}

	ctx, cancel := context.WithTimeout(ctx, serverInfoTimeout)
	defer cancel()
	tag, err := installationCLITag(ctx, selectedHost)
	if err != nil {
		logger.L(ctx).Debug("no CLI version from the installation", logger.Err(err))
		return ""
	}
	if !upgradeApplies(tag, "v"+logger.Version) {
		return ""
	}
	return "Install the CLI of this installation: nullify update --version " + tag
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
