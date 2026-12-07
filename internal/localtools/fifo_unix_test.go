//go:build !windows

package localtools

import (
	"context"
	"encoding/json"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadFIFOIsRefused(t *testing.T) {
	x, env := newTestExecutor(t, fixture{})
	require.NoError(t, syscall.Mkfifo(env.path("pipe"), 0o644))

	got := x.Handle(context.Background(), Call{ID: "c", Name: "read", Input: json.RawMessage(`{"file_path":"pipe"}`)}, nil, nil)

	require.Equal(t, failedRun("local_read: the path is not a regular file"), got)
}
