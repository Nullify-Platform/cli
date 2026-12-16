//go:build !windows

package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/gitfirewall"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestGitPrePushChain(t *testing.T) {
	previous := managedSettings
	oldHost, oldOrg, oldBundle := host, orgFlag, caBundle
	host, orgFlag, caBundle = "", "", ""
	t.Cleanup(func() { managedSettings = previous; host, orgFlag, caBundle = oldHost, oldOrg, oldBundle })
	managedSettings = nil
	refs := "HEAD " + strings.Repeat("a", 40) + " refs/heads/first " + strings.Repeat("0", 40) + "\n" +
		"(delete) " + strings.Repeat("0", 40) + " refs/heads/last " + strings.Repeat("b", 40) + "\n"
	remote := "https://example.invalid/repository"
	for _, test := range []struct {
		name, status      string
		launcher, managed bool
	}{
		{"installed allows", "0", false, false},
		{"installed blocks", "1", false, false},
		{"installed fails closed", "3", false, false},
		{"launcher allows", "0", true, false},
		{"launcher blocks", "1", true, false},
		{"managed launch checks once", "0", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			managedSettings = nil
			if test.managed {
				managedSettings = &managed.Settings{Files: []string{"managed.json"}, RequiredGuardrails: managed.Guardrails{GitHooks: []string{"pre-push"}}}
			}
			dir, tmp := t.TempDir(), t.TempDir()
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			t.Setenv("TMPDIR", tmp)
			t.Setenv("STATUS", test.status)
			t.Setenv("NULLIFY_HOST", "")
			t.Setenv("NULLIFY_CA_BUNDLE", "")
			t.Setenv("NULLIFY_ORG", "")
			stub := filepath.Join(dir, "nullify")
			require.NoError(t, os.WriteFile(stub, []byte(`#!/bin/sh
printf '%s\n' "$@" >>check-args
cat >check-stdin
exit "$STATUS"
`), 0700))
			path := filepath.Join(dir, "pre-push")
			original := `#!/bin/sh
printf '%s\n' "$@" >old-args
cat >old-stdin
`
			require.NoError(t, os.WriteFile(path, []byte(original), 0700))
			if !test.launcher || test.managed {
				plan, err := planInstall(dir, prePushHook)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(path, []byte(plan.content), 0700))
			}
			if test.launcher {
				launch := t.TempDir()
				require.NoError(t, writePushHooks(launch, dir, stub, gitfirewall.Approval{}))
				path = filepath.Join(launch, "pre-push")
			}
			run := exec.CommandContext(t.Context(), path, "origin", remote)
			run.Dir = dir
			run.Stdin = strings.NewReader(refs)
			out, err := run.CombinedOutput()
			require.NotContains(t, string(out), remote)
			check := func(name, want string) {
				t.Helper()
				got, err := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, err)
				require.Equal(t, want, string(got))
			}
			if test.status == "0" {
				require.NoError(t, err, string(out))
				check("old-args", "origin\n"+remote+"\n")
				check("old-stdin", refs)
			} else {
				require.Error(t, err)
				require.NoFileExists(t, filepath.Join(dir, "old-stdin"))
			}
			check("check-stdin", remote+"\x00"+refs+"\x00")
			if test.launcher {
				check("check-args", "git\ncheck-push\n--launcher\n")
			} else {
				check("check-args", "git\ncheck-push\n--hook\n")
			}
			entries, err := os.ReadDir(tmp)
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

func TestGitPushRequiresPinnedScope(t *testing.T) {
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}, RequiredGuardrails: managed.Guardrails{GitHooks: []string{"pre-push"}}}
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader("git@github.com:team/repo.git\x00HEAD " + strings.Repeat("1", 40) + " refs/heads/topic " + strings.Repeat("0", 40) + "\n\x00"))
	require.ErrorContains(t, checkGitPush(t.Context(), cmd, "--hook"), "requires a workspace host")
	cmd.SetIn(strings.NewReader("malformed"))
	require.ErrorContains(t, checkGitPush(t.Context(), cmd, "--launcher"), "missing Git push destination")
}

func TestGitLaunchNative(t *testing.T) {
	cmd := &cobra.Command{}
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	require.NoError(t, launchGit(t.Context(), cmd, []string{"--version"}))
	require.Contains(t, output.String(), "git version")
	for _, args := range [][]string{
		{"push", "--no-verify"}, {"push", "--no-ver"}, {"send-pack"}, {"-c", "core.hooksPath=/tmp", "push"},
	} {
		require.Equal(t, ExitUsageError, ExitCodeForError(launchGit(t.Context(), cmd, args)))
	}
	t.Setenv("NULLIFY_TOKEN", "sample")
	for _, entry := range gitChildEnv() {
		require.False(t, strings.HasPrefix(entry, "NULLIFY_"))
	}
}

func TestGitApprovalHookReason(t *testing.T) {
	dir := t.TempDir()
	launcher := t.TempDir()
	stub := filepath.Join(dir, "reviewer's cli")
	reason := "contractor's work \u0024HOME \u0060not-a-command\u0060 nullify git check-push --hook"
	remote := "https://github.com/acme/team.git"
	refs := "HEAD " + strings.Repeat("f", 40) + " refs/heads/topic " + strings.Repeat("0", 40) + "\n"
	require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >args\ncat >payload\nexit 1\n"), 0700))
	require.NoError(t, writePushHooks(launcher, dir, stub, gitfirewall.Approval{Reason: reason}))
	run := exec.CommandContext(t.Context(), filepath.Join(launcher, "pre-push"), "origin", remote)
	run.Dir = dir
	run.Stdin = strings.NewReader(refs)
	out, err := run.CombinedOutput()
	require.Error(t, err)
	require.NotContains(t, string(out), reason)
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	require.NoError(t, err)
	require.Contains(t, string(args), "git\n--request-approval\ncheck-push\n--launcher\n")
	require.NotContains(t, string(args), reason)
	payload, err := os.ReadFile(filepath.Join(dir, "payload"))
	require.NoError(t, err)
	require.Equal(t, remote+"\x00"+reason+"\x00"+refs+"\x00", string(payload))
}

func TestGitRejectsIncompleteHookInputAndAlias(t *testing.T) {
	cmd := &cobra.Command{}
	cmd.SetIn(strings.NewReader("https://github.com/acme/team.git\x00"))
	require.ErrorContains(t, checkGitPush(t.Context(), cmd, "--launcher"), "incomplete")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "alias.ship")
	t.Setenv("GIT_CONFIG_VALUE_0", "push")
	require.Equal(t, ExitUsageError, ExitCodeForError(launchGit(t.Context(), cmd, []string{"ship"})))
}

func TestGitPushOptionParsing(t *testing.T) {
	for _, test := range []struct {
		args   []string
		target string
	}{
		{nil, ""},
		{[]string{"-uf", "origin", "HEAD:refs/heads/topic"}, "origin"},
		{[]string{"-o", "ci.skip", "origin", "HEAD"}, "origin"},
		{[]string{"--push-option=ci.skip", "--force-with-lease=refs/heads/main:abcd", "origin"}, "origin"},
		{[]string{"--repo", "other", "--all"}, "other"},
		{[]string{"--verify", "--no-progress", "--tags", "--", "origin"}, "origin"},
		{[]string{"--signed", "--atomic", "origin", "-v", "HEAD"}, "origin"},
	} {
		got, err := parsePushOptions(test.args)
		require.NoError(t, err)
		require.Equal(t, test.target, got.target)
	}
	for _, option := range []string{"--no-verify", "--no-veri", "--no-ver", "--no-ve", "--no-v", "--no-", "--no", "--n", "--no-no-verify", "--verify=false", "--no-verify=1", "--recurse-submodules=on-demand", "--exec=other", "--rec", "--repo="} {
		_, err := parsePushOptions([]string{"origin", option, "HEAD"})
		require.Error(t, err, option)
	}
}
