//go:build !windows

package localtools

import (
	"context"
	"encoding/json"
	"os"
	"syscall"
	"testing"

	"github.com/nullify-platform/cli/internal/permissions"
	"github.com/stretchr/testify/require"
)

func TestNewFileHonoursTheUmask(t *testing.T) {
	tests := []struct {
		name  string
		umask int
		want  os.FileMode
	}{
		{name: "common umask", umask: 0o022, want: 0o644},
		{name: "private umask", umask: 0o077, want: 0o600},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := syscall.Umask(tt.umask)
			t.Cleanup(func() { syscall.Umask(old) })
			x, env := newTestExecutor(t, fixture{mode: permissions.ModeAcceptEdits})

			x.Handle(context.Background(), Call{ID: "c", Name: "write", Input: json.RawMessage(`{"file_path":"new.txt","content":"x"}`)}, nil, nil)

			info, err := os.Stat(env.path("new.txt"))
			require.NoError(t, err)
			require.Equal(t, tt.want, info.Mode().Perm())
		})
	}
}
