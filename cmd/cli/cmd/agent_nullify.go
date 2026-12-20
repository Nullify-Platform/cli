package cmd

import (
	"context"

	"github.com/nullify-platform/cli/internal/daemon"
)

// daemonNullifyAgent opens a new Nullify chat with the CLI login for each
// "nullify" session of the daemon.
func daemonNullifyAgent() daemon.NullifyAgentFactory {
	return func(ctx context.Context, _, _ string) (daemon.NullifyAgent, error) {
		setup, err := prepareChat(ctx)
		if err != nil {
			return nil, err
		}
		opened, err := newChat(ctx, setup.rest, setup.general)
		if err != nil {
			return nil, err
		}
		session, _, err := openChosenChat(ctx, setup, opened)
		if err != nil {
			return nil, err
		}
		return session, nil
	}
}
