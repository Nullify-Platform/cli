//go:build unix

package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every case stops before the script installs a binary, because the script can write to /usr/local/bin.
func TestInstallScriptRefusesAnUnsafeInternalCopy(t *testing.T) {
	const curl = `#!/bin/sh
for url; do :; done
while [ "$1" != "-o" ]; do shift; done
case "$url" in
  https://files.example.com/cli/v1.2.3/checksums.txt)
    for name in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do echo "0000  nullify_$name.tar.gz"; done > "$2" ;;
  https://files.example.com/cli/v1.2.3/nullify_*.tar.gz) echo archive > "$2" ;;
  *) exit 22 ;;
esac
`
	bin := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(bin, "curl"), []byte(curl), 0o755))

	tests := []struct {
		name string
		env  string
		args []string
		want string
	}{
		{name: "no version", args: []string{"--base-url", "https://files.example.com/cli"}, want: "a download address needs --version"},
		{name: "no version with the variable", env: "https://files.example.com/cli", want: "a download address needs --version"},
		{name: "no https", args: []string{"--base-url=http://files.example.com/cli", "--version", "v1.2.3"}, want: "must start with https://"},
		{name: "wrong checksum", args: []string{"--base-url", "https://files.example.com/cli/", "--version", "v1.2.3"}, want: "Checksum verification failed!"},
		{name: "wrong checksum with the variable", env: "https://files.example.com/cli", args: []string{"--version", "1.2.3"}, want: "Checksum verification failed!"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			script := exec.CommandContext(t.Context(), "sh", append([]string{filepath.Join("..", "..", "..", "install.sh")}, tt.args...)...)
			script.Env = []string{
				"PATH=" + strings.Join([]string{bin, "/usr/bin", "/bin"}, string(os.PathListSeparator)),
				"HOME=" + t.TempDir(),
				"NULLIFY_CLI_DOWNLOAD_URL=" + tt.env,
			}

			output, err := script.CombinedOutput()

			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit)
			require.Contains(t, string(output), tt.want)
		})
	}
}
