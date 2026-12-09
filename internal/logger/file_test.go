package logger

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigureFileLogger(t *testing.T) {
	tests := []struct {
		name      string
		existing  string
		level     string
		wantStart string
	}{
		{name: "appends to a small file", existing: "earlier line\n", level: "debug", wantStart: "earlier line\n"},
		{name: "starts again above 10 MB", existing: strings.Repeat("x", maxLogFileBytes+1), level: "debug", wantStart: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "logs", "chat.log")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte(tt.existing), 0o644))

			ctx, err := ConfigureFileLogger(context.Background(), tt.level, path)
			require.NoError(t, err)
			L(ctx).Debug("chat connected", String("chatId", "01JCHAT"))
			Close(ctx)

			data, err := os.ReadFile(path)
			require.NoError(t, err)
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
			require.True(t, strings.HasPrefix(string(data), tt.wantStart))
			require.Contains(t, string(data[len(tt.wantStart):]), "chat connected")
		})
	}
}
