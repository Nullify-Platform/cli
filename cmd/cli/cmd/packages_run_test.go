package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestPackageAliases(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.Flags().Bool("powershell", false, "")
	var out bytes.Buffer
	cmd.SetOut(&out)
	require.Error(t, packagesAliasesCmd.RunE(cmd, []string{"npm", "./pip"}))
	require.Empty(t, out.String())
	require.NoError(t, packagesAliasesCmd.RunE(cmd, []string{"npm"}))
	require.Contains(t, out.String(), "alias npm=")
	require.Contains(t, out.String(), "packages run -- npm")
	out.Reset()
	require.NoError(t, cmd.Flags().Set("powershell", "true"))
	require.NoError(t, packagesAliasesCmd.RunE(cmd, []string{"uv"}))
	require.Contains(t, out.String(), "function global:uv")
	require.Contains(t, out.String(), "packages run -- uv @args")
}

func TestPackageDelegate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable")
	}
	if os.Getenv("NULLIFY_TEST_MANAGER") == "child" {
		require.NoError(t, runNativeManager(t.Context(), []string{"npm", "--demo", "with space", "$(literal)"}))
		return
	}
	dir := t.TempDir()
	script := `#!/bin/sh
test -z "$NULLIFY_TOKEN" || exit 2
printf '%s\n' "$@"
exit 37
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "npm"), []byte(script), 0700))
	binary, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestPackageDelegate$")
	cmd.Env = []string{"PATH=" + dir, "NULLIFY_TEST_MANAGER=child", "NULLIFY_TOKEN=fixture"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 37, exit.ExitCode(), string(out))
	require.Equal(t, "--demo\nwith space\n$(literal)\n", string(out))
}

func TestUnauthenticatedPackageLaunch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable")
	}
	if os.Getenv("NULLIFY_TEST_OFFLINE_INSTALL") == "child" {
		cmd := &cobra.Command{}
		cmd.SetContext(t.Context())
		require.NoError(t, runCheckedPackage(cmd, []string{"npm", "install", "example@1.0.0"}, false))
		return
	}

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "npm"), []byte("#!/bin/sh\nexit 37\n"), 0700))
	binary, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), binary, "-test.run=^TestUnauthenticatedPackageLaunch$")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "PATH=" + dir, "NULLIFY_TEST_OFFLINE_INSTALL=child"}

	out, err := cmd.CombinedOutput()

	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 37, exit.ExitCode(), string(out))
	require.Contains(t, string(out), "nullify auth login")
}
