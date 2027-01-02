//go:build !windows

package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/localfirewall"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func invokeRawGit(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	cmd := &cobra.Command{Use: "git"}
	cmd.SetContext(t.Context())
	cmd.Flags().SetInterspersed(false)
	require.NoError(t, cmd.ParseFlags(append([]string{"--"}, args...)))
	require.Zero(t, cmd.ArgsLenAtDash())

	var out, diagnostic bytes.Buffer
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetOut(&out)
	cmd.SetErr(&diagnostic)
	err := runGitCommand(cmd, cmd.Flags().Args())
	return out.String(), diagnostic.String(), err
}

func TestGitShimNativeCommands(t *testing.T) {
	native, err := exec.LookPath("git")
	require.NoError(t, err)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_PAGER", "cat")
	t.Setenv("GIT_TEST_NAME", "includes spaces")
	bin := localfirewall.BinDir(home)
	require.NoError(t, os.MkdirAll(bin, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nexit 93\n"), 0700))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	dir := filepath.Join(home, "working tree")
	_, diagnostic, err := invokeRawGit(t, "", "init", "-q", dir)
	require.NoError(t, err, diagnostic)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "push"), []byte("untracked\n"), 0600))
	for _, args := range [][]string{
		{"--help"}, {"--version"}, {"version", "--build-options"}, {"--exec-path"},
		{"--no-pager", "--no-optional-locks", "-c", "core.quotepath=false", "-C", home, "-C", "working tree", "status", "--porcelain=v2", "-z", "--", "push"},
		{"-C", dir, "-c", "user.name=with spaces", "config", "--get", "user.name"},
		{"--git-dir=" + filepath.Join(dir, ".git"), "--work-tree", dir, "rev-parse", "--git-dir"},
		{"--config-env=user.name=GIT_TEST_NAME", "config", "--get", "user.name"},
		{"-C", dir, "hash-object", "--stdin"},
		{"-C", dir, "--literal-pathspecs", "ls-files", "--others", "-z"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			const input = "synthetic\x00blob\n"
			reference := exec.CommandContext(t.Context(), native, args...)
			reference.Stdin = strings.NewReader(input)
			want, err := reference.Output()
			require.NoError(t, err)
			got, stderr, err := invokeRawGit(t, input, args...)
			require.NoError(t, err, stderr)
			require.Equal(t, string(want), got)
			require.Empty(t, stderr)
		})
	}

	out, stderr, err := invokeRawGit(t, "", "-C", dir, "config", "--get", "absent.key")
	require.Equal(t, 1, ExitCodeForError(err))
	require.Empty(t, out)
	require.Empty(t, stderr)
	t.Setenv("PATH", bin)
	_, _, err = invokeRawGit(t, "", "--version")
	require.ErrorContains(t, err, "install native Git")
}

func TestGitShimPushGuardrails(t *testing.T) {
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_TERMINAL_PROMPT", "0")
	t.Setenv("NULLIFY_TOKEN", "fixture")
	dir := t.TempDir()
	_, diagnostic, err := invokeRawGit(t, "", "init", "-q", dir)
	require.NoError(t, err, diagnostic)
	_, diagnostic, err = invokeRawGit(t, "", "-C", dir, "config", "alias.ship", "push")
	require.NoError(t, err, diagnostic)
	t.Setenv("GIT_CONFIG", os.DevNull)

	for _, args := range [][]string{
		{"-C", dir, "--no-pager", "ship"},
		{"--git-dir", filepath.Join(dir, ".git"), "ship"},
		{"-c", "alias.publish=push", "publish"},
		{"-c", "CoRe.HooksPath=/tmp", "push", "origin"},
		{"-c", "remote.origin.pushurl=https://example.invalid/user/project", "push"},
		{"--config-env=remote.origin.url=HOME", "push", "origin"},
		{"--git-dir", filepath.Join(dir, ".git"), "push"},
		{"-C", dir, "--no-pager", "push", "-uf", "origin", "--no-ver", "HEAD"},
		{"--no-optional-locks", "send-pack", "origin", "HEAD"},
		{"-C", dir, "remote-https", "origin"},
		{"--exec-path=/tmp", "push", "origin"},
		{"--approval", "example", "push"},
		{"push", "--repo=origin", "other"},
		{"push", "--repo=origin", "--repo=other"},
	} {
		_, _, err := invokeRawGit(t, "", args...)
		require.Equal(t, ExitUsageError, ExitCodeForError(err), args)
	}

	for _, args := range [][]string{
		{"-c", "credential.helper=", "-c", "core.quotepath=false", "--no-pager", "-C", dir, "push", "-uf", "origin", "HEAD"},
		{"-C", dir, "push", "--repo=origin", "--all"},
		{"-C", dir, "push", "--porcelain", "--force-with-lease", "git@example.invalid:team/project", "HEAD"},
	} {
		_, _, err := invokeRawGit(t, "", args...)
		require.Equal(t, ExitAuthError, ExitCodeForError(err), args)
	}
}

func TestGitShimDispatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	self, err := canonicalGitLauncher()
	require.NoError(t, err)
	bin := localfirewall.BinDir(home)
	require.NoError(t, localfirewall.Install(bin, self, []string{"git"}))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, name := range []string{"git", filepath.Join(bin, "git")} {
		argv, ok := userFirewallArgs([]string{name, "-C", home, "--version"})
		require.True(t, ok)
		require.Equal(t, []string{"git", "--", "-C", home, "--version"}, argv)
		out, stderr, err := invokeRawGit(t, "", argv[2:]...)
		require.NoError(t, err, stderr)
		require.Contains(t, out, "git version")
	}
	t.Setenv("PATH", bin)
	_, err = checkedGitBinary()
	require.Error(t, err)
}
