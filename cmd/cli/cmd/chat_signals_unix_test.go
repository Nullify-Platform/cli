//go:build !windows

package cmd

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestChatStopsOnSignals(t *testing.T) {
	tests := []struct {
		name   string
		signal syscall.Signal
	}{
		{name: "the terminal closes", signal: syscall.SIGHUP},
		{name: "the process is told to end", signal: syscall.SIGTERM},
		{name: "an interrupt", signal: syscall.SIGINT},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, stop := withStopSignals(context.Background())
			defer stop()

			require.NoError(t, syscall.Kill(os.Getpid(), tt.signal))
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}

			require.ErrorIs(t, ctx.Err(), context.Canceled)
		})
	}
}
