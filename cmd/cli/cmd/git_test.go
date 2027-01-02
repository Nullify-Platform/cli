//go:build !windows

package cmd

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/agenthook"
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
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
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
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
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

func TestGitCommitOptionParsingAndInterception(t *testing.T) {
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
	for _, allowed := range [][]string{
		{"-m", "feat: add scanner"},
		{"-am", "fix: handle edge case"},
		{"-m", "-n"},
		{"--message=--no-verify"},
		{"--", "-n", "--no-verify"},
	} {
		require.NoError(t, parseCommitOptions(allowed), allowed)
	}
	for _, rejected := range [][]string{
		{"-n", "-m", "skip"},
		{"-an", "-m", "skip"},
		{"-u", "-n", "-m", "x"},
		{"-S", "-n", "-m", "x"},
		{"--untracked-files", "--no-verify", "-m", "x"},
		{"--no-verify", "-m", "skip"},
		{"--no-ver", "-m", "skip"},
		{"-m", "skip", "--no-verify"},
	} {
		require.Error(t, parseCommitOptions(rejected), rejected)
	}

	cmd := &cobra.Command{}
	var output bytes.Buffer
	cmd.SetOut(&output)
	cmd.SetErr(&output)
	for _, args := range [][]string{
		{"commit", "--no-verify", "-m", "bypass"},
		{"commit", "-n", "-m", "bypass"},
		{"commit", "-u", "-n", "-m", "x"},
		{"commit", "-S", "-n", "-m", "x"},
		{"commit", "--untracked-files", "--no-verify", "-m", "x"},
		{"-c", "core.hooksPath=/tmp", "commit", "-m", "bypass"},
		{"-c", "include.path=/tmp/evil.gitconfig", "commit", "-m", "bypass"},
		{"-c", "credential.helper=/tmp/evil.sh", "commit", "-m", "bypass"},
		{"merge", "--no-verify", "topic"},
		{"rebase", "--no-verify", "main"},
		{"cherry-pick", "--no-verify", "HEAD"},
		{"am", "--no-verify", "patch.diff"},
		{"-c", "core.hooksPath=/tmp", "merge", "topic"},
	} {
		require.Equal(t, ExitUsageError, ExitCodeForError(launchGit(t.Context(), cmd, args)), args)
	}
	// -n on git merge means --no-commit, NOT --no-verify.
	require.NoError(t, parseNoVerifyOnly("merge", []string{"-n", "topic"}))
}

func TestGitChildEnvStripsConfigAndExecPathOverrides(t *testing.T) {
	t.Setenv("NULLIFY_TOKEN", "secret")
	t.Setenv("GIT_CONFIG_PARAMETERS", "'core.hooksPath=/dev/null'")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.hooksPath")
	t.Setenv("GIT_CONFIG_VALUE_0", "/dev/null")
	t.Setenv("GIT_EXEC_PATH", "/tmp/evil")

	env := gitChildEnv()
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		require.NotEqual(t, "NULLIFY_TOKEN", key)
		require.NotEqual(t, "GIT_CONFIG_PARAMETERS", key)
		require.NotEqual(t, "GIT_CONFIG_COUNT", key)
		require.NotEqual(t, "GIT_CONFIG_KEY_0", key)
		require.NotEqual(t, "GIT_CONFIG_VALUE_0", key)
		require.NotEqual(t, "GIT_EXEC_PATH", key)
	}
}

func TestGitPreToolHookBlocksBypasses(t *testing.T) {
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
	for _, cmd := range []string{
		"git commit --no-verify -m bypass",
		"git commit -n -m bypass",
		"git push --no-verify origin main",
		"git -c core.hooksPath=/dev/null commit -m x",
		"git -c include.path=/tmp/x commit -m x",
		"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null git commit -m x",
		"git send-pack origin HEAD",
		"GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0='push --no-verify' /usr/bin/git x",
	} {
		gate, msg := evaluateGitHookCommand(t.Context(), cmd, t.TempDir())
		require.Equal(t, "deny", string(gate), cmd)
		require.NotEmpty(t, msg, cmd)
	}
	for _, safe := range []string{
		"echo git commit --no-verify",
		"git status",
		"git diff HEAD",
		"ls -la",
	} {
		gate, _ := evaluateGitHookCommand(t.Context(), safe, t.TempDir())
		require.Equal(t, "allow", string(gate), safe)
	}
}

func TestGitCommitHooksChainingAndOverride(t *testing.T) {
	dir := t.TempDir()
	launch := t.TempDir()
	stub := filepath.Join(dir, "nullify")
	require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >>check-args\nexit 0\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pre-commit"), []byte("#!/bin/sh\necho chained-pre-commit >chained-pre\n"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "commit-msg"), []byte("#!/bin/sh\necho \"$1\" >chained-msg\n"), 0700))

	require.NoError(t, writeCommitHooks(launch, dir, stub, "emergency hotfix INC-99", false))

	// Run pre-commit hook.
	preCmd := exec.CommandContext(t.Context(), filepath.Join(launch, "pre-commit"))
	preCmd.Dir = dir
	out, err := preCmd.CombinedOutput()
	require.NoError(t, err, string(out))
	chainedPre, err := os.ReadFile(filepath.Join(dir, "chained-pre"))
	require.NoError(t, err)
	require.Equal(t, "chained-pre-commit\n", string(chainedPre))

	// Run commit-msg hook.
	msgFile := filepath.Join(dir, "COMMIT_EDITMSG")
	require.NoError(t, os.WriteFile(msgFile, []byte("fix: hotfix\n"), 0600))
	msgCmd := exec.CommandContext(t.Context(), filepath.Join(launch, "commit-msg"), msgFile)
	msgCmd.Dir = dir
	out, err = msgCmd.CombinedOutput()
	require.NoError(t, err, string(out))
	chainedMsg, err := os.ReadFile(filepath.Join(dir, "chained-msg"))
	require.NoError(t, err)
	require.Equal(t, msgFile+"\n", string(chainedMsg))

	args, err := os.ReadFile(filepath.Join(dir, "check-args"))
	require.NoError(t, err)
	require.Contains(t, string(args), "--override-reason=emergency hotfix INC-99")
	require.Contains(t, string(args), "check-commit\n--launcher")
	require.Contains(t, string(args), "--commit-msg\n"+msgFile)
}

func TestReadBoundedFileAndResolveHooksWithGitDir(t *testing.T) {
	tmp := t.TempDir()
	okPath := filepath.Join(tmp, "ok.txt")
	require.NoError(t, os.WriteFile(okPath, []byte("hello"), 0o600))
	got, err := readBoundedFile(okPath, 10)
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), got)

	bigPath := filepath.Join(tmp, "big.txt")
	require.NoError(t, os.WriteFile(bigPath, bytes.Repeat([]byte("a"), 11), 0o600))
	_, err = readBoundedFile(bigPath, 10)
	require.Error(t, err)

	// Verify --git-dir is forwarded to resolveOriginalHooksDir when running from outside the repo.
	repoDir := t.TempDir()
	outsideDir := t.TempDir()
	initCmd := exec.CommandContext(t.Context(), "git", "-C", repoDir, "init")
	out, err := initCmd.CombinedOutput()
	require.NoError(t, err, string(out))

	bin, err := checkedGitBinary()
	require.NoError(t, err)
	gitDir := filepath.Join(repoDir, ".git")

	hooksDir, err := resolveOriginalHooksDir(t.Context(), bin, outsideDir, "--git-dir", gitDir, "--work-tree", repoDir)
	require.NoError(t, err)
	wantHooks, err := filepath.EvalSymlinks(filepath.Join(gitDir, "hooks"))
	require.NoError(t, err)
	gotHooks, err := filepath.EvalSymlinks(hooksDir)
	require.NoError(t, err)
	require.Equal(t, wantHooks, gotHooks)
}

func TestGitPreToolHookRequiresVerifiedAccess(t *testing.T) {
	resetCommandFlags(t)
	t.Setenv("HOME", t.TempDir())
	for _, name := range []string{"NULLIFY_TOKEN", "NULLIFY_HOST", "NULLIFY_ORG", "NULLIFY_GITHUB_OWNER_ID", "GITHUB_ACTIONS"} {
		t.Setenv(name, "")
	}
	prev := managedSettings
	t.Cleanup(func() { managedSettings = prev })
	managedSettings = &managed.Settings{Files: []string{"managed.json"}}
	for _, kind := range []string{"claude-code", "codex", "cursor"} {
		for _, input := range []string{
			"bad json", "{}",
			`{"tool_name":"Bash","tool_input":{"command":"git push"},"command":"git push"}`,
			`{"tool_name":"Bash","tool_input":{"command":"git push"},"command":"git.exe push"}`,
		} {
			var out, stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetIn(strings.NewReader(input))
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			err := runGitPreToolHook(t.Context(), cmd, []string{"--hook", kind})
			if kind == "claude-code" {
				require.Error(t, err)
				require.Equal(t, agenthook.BlockExit, ExitCodeForError(err))
				require.Contains(t, stderr.String(), "Developer firewall")
			} else {
				require.NoError(t, err)
				require.Contains(t, out.String(), `"deny"`, kind)
				require.Contains(t, out.String(), "Developer firewall")
			}
		}
	}
}

func TestAgentPushRequiresExecutableHookInTargetRepo(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	bin, err := checkedGitBinary()
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, exec.CommandContext(t.Context(), bin, "-C", dir, "init", "-q").Run())
	require.False(t, gitPushRouted(t.Context(), bin, dir, bin))
	hook := filepath.Join(dir, ".git", "hooks", "pre-push")
	require.NoError(t, os.WriteFile(hook, []byte("#!/bin/sh\n"+prePushHook.block()), 0600))
	require.False(t, gitPushRouted(t.Context(), bin, dir, bin))
	require.NoError(t, os.Chmod(hook, 0700))
	require.True(t, gitPushRouted(t.Context(), bin, dir, bin))
	require.False(t, gitPushRouted(t.Context(), bin, t.TempDir(), bin))
}

func TestDeveloperFirewallPolicyLinks(t *testing.T) {
	for command, tab := range map[string]string{"git": "git", "packages": "policy"} {
		cmd, _, err := rootCmd.Find([]string{command})
		require.NoError(t, err)
		require.Contains(t, cmd.Long, "Developer firewall")
		require.Contains(t, cmd.Long, "/developer-firewall?tab="+tab)
	}
}

func TestNoVerifySkipsOnlyTheHooksOfTheRepository(t *testing.T) {
	tests := []struct {
		command string
		args    string
		want    string
		skipped bool
	}{
		{command: "commit", args: "--no-verify -m x", want: "-m x", skipped: true},
		{command: "commit", args: "-n -m x", want: "-m x", skipped: true},
		{command: "commit", args: "-anm x", want: "-am x", skipped: true},
		{command: "commit", args: "-m -n", want: "-m -n"},
		{command: "commit", args: "-mno", want: "-mno"},
		{command: "commit", args: "-uno -m x", want: "-uno -m x"},
		{command: "commit", args: "-Sname -n -m x", want: "-Sname -m x", skipped: true},
		{command: "commit", args: "--message --no-verify", want: "--message --no-verify"},
		{command: "commit", args: "-m x -- -n", want: "-m x -- -n"},
		{command: "push", args: "--no-verify origin main", want: "origin main", skipped: true},
		{command: "push", args: "-n origin", want: "-n origin"},
		{command: "merge", args: "-n topic", want: "-n topic"},
		{command: "log", args: "--no-verify", want: "--no-verify"},
	}
	for _, tt := range tests {
		t.Run(tt.command+" "+tt.args, func(t *testing.T) {
			rest, skipped := withoutNoVerify(tt.command, strings.Fields(tt.args))

			require.Equal(t, tt.want, strings.Join(rest, " "))
			require.Equal(t, tt.skipped, skipped)
		})
	}
}

func TestNoVerifyKeepsTheNullifyCheck(t *testing.T) {
	original, hooks := t.TempDir(), t.TempDir()
	marker := filepath.Join(original, "ran")
	require.NoError(t, os.WriteFile(filepath.Join(original, "pre-commit"), []byte("#!/bin/sh\ntouch "+shellPath(marker)+"\n"), 0o700))
	stub := filepath.Join(original, "nullify")
	require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\nexit 7\n"), 0o700))

	require.NoError(t, writeCommitHooks(hooks, original, stub, "", true))
	require.NoError(t, writePushHooksWithOverride(hooks, original, stub, gitfirewall.Approval{}, "", true))

	require.Error(t, exec.CommandContext(t.Context(), filepath.Join(hooks, "pre-commit")).Run())
	require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o700))
	require.NoError(t, exec.CommandContext(t.Context(), filepath.Join(hooks, "pre-commit")).Run())
	require.NoFileExists(t, marker)
}

func TestAnOverrideKeepsTheNullifyCheck(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "a commit with other hooks", args: []string{"-c", "core.hooksPath=/dev/null", "commit", "-qm", "x"}},
		{name: "a commit with a repository folder", args: []string{"--git-dir=.git", "--work-tree=.", "commit", "-qm", "x"}},
		{name: "a commit without a repository hook", args: []string{"-c", "hook.pre-commit.enabled=false", "commit", "-qm", "x"}},
		{name: "a commit with a command-line alias", args: []string{"-c", "alias.zz=commit -qm x", "zz"}},
		{name: "a push with other hooks", args: []string{"-c", "core.hooksPath=/dev/null", "push", "-q", "origin", "HEAD:refs/heads/x"}},
		{name: "a push with a repository folder", args: []string{"--git-dir=.git", "push", "-q", "origin", "HEAD:refs/heads/x"}},
		{name: "a push with a transport program", args: []string{"push", "-q", "--receive-pack=git-receive-pack", "origin", "HEAD:refs/heads/x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
			dir, remote := t.TempDir(), t.TempDir()
			t.Chdir(dir)
			for _, args := range [][]string{{"init", "-q", "--bare", remote}, {"init", "-q"}, {"config", "user.name", "t"}, {"config", "user.email", "t@example.com"},
				{"remote", "add", "origin", remote}, {"commit", "-q", "--allow-empty", "-m", "one"}} {
				require.NoError(t, exec.CommandContext(t.Context(), "git", args...).Run())
			}
			require.NoError(t, os.WriteFile("a.py", []byte("a = 1\n"), 0o600))
			require.NoError(t, exec.CommandContext(t.Context(), "git", "add", "a.py").Run())
			checked := filepath.Join(t.TempDir(), "checked")
			stub := filepath.Join(t.TempDir(), "nullify")
			require.NoError(t, os.WriteFile(stub, []byte("#!/bin/sh\ntouch "+shellPath(checked)+"\nexit 7\n"), 0o700))
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			cmd.SetErr(io.Discard)

			err := launchNativeGit(t.Context(), cmd, tt.args, stub)

			require.Error(t, err)
			require.FileExists(t, checked)
		})
	}
}

func TestAnAliasGetsTheChecksOfItsCommand(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config")
	require.NoError(t, os.WriteFile(config, []byte("[alias]\n\tci = commit -m 'two words'\n\tship = push origin\n\tgo = ship --tags\n\tsh = !git push\n\tloop = loop\n\tst = status\n"), 0o600))
	t.Setenv("GIT_CONFIG_GLOBAL", config)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	bin, err := exec.LookPath("git")
	require.NoError(t, err)
	tests := []struct {
		args []string
		want []string
	}{
		{args: []string{"-C", dir, "ci", "--amend"}, want: []string{"-C", dir, "commit", "-m", "two words", "--amend"}},
		{args: []string{"go", "HEAD"}, want: []string{"push", "origin", "--tags", "HEAD"}},
		{args: []string{"sh"}, want: []string{"sh"}},
		{args: []string{"loop"}, want: []string{"loop"}},
		{args: []string{"st", "-s"}, want: []string{"status", "-s"}},
		{args: []string{"unknown"}, want: []string{"unknown"}},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			require.Equal(t, tt.want, expandGitAlias(t.Context(), bin, tt.args))
		})
	}
}
