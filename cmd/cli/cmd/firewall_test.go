//go:build !windows

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestUserFirewallLifecycle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	native := filepath.Join(home, "native")
	require.NoError(t, os.Mkdir(native, 0700))
	t.Setenv("PATH", native)
	install := func(name string) {
		require.NoError(t, os.WriteFile(filepath.Join(native, name), []byte("#!/bin/sh\nexit 0\n"), 0700))
	}
	for _, name := range []string{"git", "npm", "pnpm", "go", "pip3"} {
		install(name)
	}
	cmd := &cobra.Command{}
	cmd.Flags().String("shell", "zsh", "")
	cmd.Flags().Bool("yes", true, "")
	cmd.Flags().Bool("dry-run", true, "")
	var out bytes.Buffer
	cmd.SetErr(&out)
	f, err := currentFirewall(cmd)
	require.NoError(t, err)
	const original = "export EXISTING=keep\n"
	require.NoError(t, os.WriteFile(f.profile, []byte(original), 0600))
	require.NoError(t, f.change(cmd, true))
	require.NoDirExists(t, f.bin)
	require.NoError(t, cmd.Flags().Set("dry-run", "false"))
	for range 2 {
		require.NoError(t, f.change(cmd, true))
	}
	require.False(t, f.checks()[1].OK)
	t.Setenv("PATH", f.bin+":"+native)
	for _, check := range f.checks() {
		require.True(t, check.OK, check.Detail)
	}
	for _, name := range []string{"git", "npm", "pnpm", "go", "pip3"} {
		args, ok := userFirewallArgs([]string{name, "--version", "with space", "--managed=false"})
		require.True(t, ok, name)
		want := []string{"packages", "run", "--", name}
		if name == "git" {
			want = []string{"git", "--"}
		}
		require.Equal(t, append(want, "--version", "with space", "--managed=false"), args)
		bin, err := nativeFirewallPath(name)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(native, name), bin)
	}
	_, ok := userFirewallArgs([]string{filepath.Join(native, "npm")})
	require.False(t, ok)
	install("uv")
	require.Error(t, localfirewall.Check(f.bin, f.self, "uv"))
	require.NoError(t, f.change(cmd, true))
	require.NoError(t, localfirewall.Check(f.bin, f.self, "uv"))
	for range 2 {
		require.NoError(t, f.change(cmd, false))
	}
	data, err := os.ReadFile(f.profile)
	require.NoError(t, err)
	require.Equal(t, original, string(data))
	require.NoFileExists(t, filepath.Join(f.bin, "git"))
	require.FileExists(t, filepath.Join(native, "git"))
}

func TestUserFirewallCollisionLeavesProfileIntact(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", home)
	cmd := &cobra.Command{}
	cmd.Flags().String("shell", "zsh", "")
	cmd.Flags().Bool("yes", false, "")
	cmd.Flags().Bool("dry-run", false, "")
	f, err := currentFirewall(cmd)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "git"), []byte("test"), 0700))
	require.NoError(t, os.MkdirAll(f.bin, 0700))
	target := filepath.Join(f.bin, "git")
	require.NoError(t, os.WriteFile(target, []byte("owned"), 0600))
	cmd.SetIn(strings.NewReader("no\n"))
	require.ErrorContains(t, f.change(cmd, true), "cancelled")
	require.NoFileExists(t, f.profile)
	cmd.SetIn(strings.NewReader("yes\n"))
	require.Error(t, f.change(cmd, true))
	require.NoFileExists(t, f.profile)
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "owned", string(data))
}

func TestFirewallDoctorOutput(t *testing.T) {
	old := outputFmt
	t.Cleanup(func() { outputFmt = old })
	outputFmt = "json"
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	checks := []routingCheck{{"git", false, "shadowed"}}
	err := writeFirewallChecks(cmd, checks)
	require.Error(t, err)
	require.Equal(t, 1, ExitCodeForError(err))
	var result struct {
		Checks []routingCheck
		Scope  string
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Equal(t, checks, result.Checks)
	require.Contains(t, result.Scope, "PATH")
}
