package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/toolchain"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestToolCommandsRequireMachinePolicy(t *testing.T) {
	previous := managedSettings
	t.Cleanup(func() { managedSettings = previous })
	managedSettings = nil
	for _, args := range [][]string{{"sync"}, {"list"}, {"doctor"}, {"install", "uv@1.0.0"}, {"run", "--", "node", "--version"}} {
		group := newToolsCommand()
		group.SilenceErrors = true
		group.SilenceUsage = true
		group.SetArgs(args)
		require.ErrorContains(t, group.ExecuteContext(t.Context()), "no managed tool policy")
	}
	managedSettings = &managed.Settings{Files: []string{"test"}, RequiredGuardrails: managed.Guardrails{ManagedTools: true}}
	_, err := managedToolManager()
	require.ErrorContains(t, err, "packageGateway")
}

func TestToolDispatch(t *testing.T) {
	previous := managedSettings
	t.Cleanup(func() { managedSettings = previous })
	managedSettings = &managed.Settings{Files: []string{"test"}, RequiredGuardrails: managed.Guardrails{ManagedTools: true, PackageGateway: "tenant.pkg.example"}}
	names := toolchain.Names()
	require.Len(t, names, 44)
	for _, name := range names {
		got, ok := packageShimArgs([]string{name, "--", "--help", "two words"})
		require.True(t, ok, name)
		if _, manager := packageManagers[name]; manager {
			require.Equal(t, []string{"packages", "run", "--managed", "--", name, "--", "--help", "two words"}, got)
		} else {
			require.Equal(t, []string{"tools", "run", "--", name, "--", "--help", "two words"}, got)
		}
	}
	require.Equal(t, pkgpolicy.EcosystemPyPI, launchEcosystem("python"))
	require.Equal(t, pkgpolicy.EcosystemNPM, launchEcosystem("node"))
	require.Empty(t, launchEcosystem("helm"))
	cmd := &cobra.Command{}
	cmd.Flags().Bool("powershell", false, "")
	var b bytes.Buffer
	cmd.SetOut(&b)
	for _, ps := range []string{"false", "true"} {
		b.Reset()
		require.NoError(t, cmd.Flags().Set("powershell", ps))
		require.NoError(t, packagesAliasesCmd.RunE(cmd, nil))
		require.Equal(t, len(names), strings.Count(b.String(), "tools run -- "))
	}
}

func TestLockedToolPathRejectsUntrustedDirectory(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	info, err := os.Stat(self)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "node"), []byte("unmanaged"), 0700))
	t.Setenv("PATH", dir)
	for _, name := range []string{"", "node"} {
		env, err := lockedToolEnv([]string{"PATH=" + dir}, info, name)
		require.Error(t, err)
		require.Nil(t, env)
	}
}
