package cmd

import (
	"bytes"
	"errors"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRuntimeErrorsAreSafeForTheTerminal(t *testing.T) {
	coded := withExitCode(ExitNetworkError, errors.New("API error 502 on /x: <html>\x1b]52;c;ZXZpbA==\x07\x1b[2Jbad gateway</html>"))
	tests := []struct {
		name     string
		err      error
		want     string
		wantCode int
	}{
		{
			name:     "clipboard write and screen clear in an error body",
			err:      coded,
			want:     "Error: API error 502 on /x: <html>bad gateway</html>\n",
			wantCode: ExitNetworkError,
		},
		{
			name:     "bidi override",
			err:      errors.New("not found: user\u202egnp.exe"),
			want:     "Error: not found: usergnp.exe\n",
			wantCode: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := &cobra.Command{Use: "test"}
			root.AddCommand(&cobra.Command{
				Use:  "run",
				RunE: func(*cobra.Command, []string) error { return tt.err },
			})
			setRuntimeErrorBehavior(root)

			var output bytes.Buffer
			root.SetOut(&output)
			root.SetErr(&output)
			root.SetArgs([]string{"run"})
			err := root.Execute()

			require.ErrorIs(t, err, tt.err)
			require.Equal(t, tt.want, output.String())
			require.Equal(t, tt.wantCode, ExitCodeForError(err))
		})
	}
}
